package smime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ocsp"
)

// RevocationStatus captures OCSP/CRL validation state for an S/MIME certificate.
type RevocationStatus string

const (
	// StatusGood confirms the certificate is currently not revoked according to OCSP/CRL.
	StatusGood RevocationStatus = "good"
	// StatusRevoked confirms the responder or CRL listed the certificate as revoked.
	StatusRevoked RevocationStatus = "revoked"
	// StatusUnknown means OCSP/CRL could not be reached or verified; callers soft-fail.
	StatusUnknown RevocationStatus = "unknown"

	defaultRevocationTTL  = 15 * time.Minute
	maxRevocationCacheLen = 2048
	maxCRLBytes           = 2 << 20
	maxOCSPBytes          = 128 << 10
)

// ErrCertRevoked is returned when an OCSP responder or CRL confirms revocation.
var ErrCertRevoked = errors.New("smime: certificate is revoked")

type revocationEntry struct {
	status  RevocationStatus
	expires time.Time
}

// RevocationChecker checks X.509 certificate revocation via OCSP and CRL with
// in-memory caching and fail-open behavior on transient network failures.
type RevocationChecker struct {
	Client *http.Client
	TTL    time.Duration
	Now    func() time.Time

	mu    sync.Mutex
	cache map[string]revocationEntry
}

// NewRevocationChecker builds a RevocationChecker using client (typically ssrfguard.Client).
func NewRevocationChecker(client *http.Client) *RevocationChecker {
	return &RevocationChecker{
		Client: client,
		TTL:    defaultRevocationTTL,
		Now:    time.Now,
		cache:  map[string]revocationEntry{},
	}
}

func (rc *RevocationChecker) now() time.Time {
	if rc != nil && rc.Now != nil {
		return rc.Now()
	}
	return time.Now()
}

func (rc *RevocationChecker) httpClient() *http.Client {
	if rc != nil && rc.Client != nil {
		return rc.Client
	}
	return &http.Client{Timeout: 5 * time.Second}
}

// Check inspects OCSP then CRL for cert against issuer. Confirmed revocation
// returns StatusRevoked with ErrCertRevoked; network/responder errors soft-fail
// and return StatusUnknown with nil error.
func (rc *RevocationChecker) Check(ctx context.Context, cert, issuer *x509.Certificate) (RevocationStatus, error) {
	if cert == nil {
		return StatusUnknown, nil
	}
	key := certCacheKey(cert)
	if st, ok := rc.cached(key); ok {
		if st == StatusRevoked {
			return StatusRevoked, ErrCertRevoked
		}
		return st, nil
	}
	st := rc.queryResponders(ctx, cert, issuer)
	if st != StatusUnknown {
		rc.store(key, st)
	}
	if st == StatusRevoked {
		return StatusRevoked, ErrCertRevoked
	}
	return st, nil
}

func (rc *RevocationChecker) queryResponders(ctx context.Context, cert, issuer *x509.Certificate) RevocationStatus {
	if st := rc.checkOCSPList(ctx, cert, issuer); st != StatusUnknown {
		return st
	}
	return rc.checkCRLList(ctx, cert, issuer)
}

func (rc *RevocationChecker) checkOCSPList(ctx context.Context, cert, issuer *x509.Certificate) RevocationStatus {
	if issuer == nil || len(cert.OCSPServer) == 0 {
		return StatusUnknown
	}
	reqBytes, err := ocsp.CreateRequest(cert, issuer, nil)
	if err != nil {
		return StatusUnknown
	}
	for _, endpoint := range cert.OCSPServer {
		if !isHTTPURL(endpoint) {
			continue
		}
		if st := rc.postOCSP(ctx, endpoint, reqBytes, cert, issuer); st != StatusUnknown {
			return st
		}
	}
	return StatusUnknown
}

func (rc *RevocationChecker) postOCSP(ctx context.Context, endpoint string, reqBytes []byte, cert, issuer *x509.Certificate) RevocationStatus {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(reqBytes))
	if err != nil {
		return StatusUnknown
	}
	req.Header.Set("Content-Type", "application/ocsp-request")
	req.Header.Set("Accept", "application/ocsp-response")
	resp, err := rc.httpClient().Do(req)
	if err != nil {
		return StatusUnknown
	}
	defer closeQuietRC(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return StatusUnknown
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxOCSPBytes))
	if err != nil {
		return StatusUnknown
	}
	parsed, err := ocsp.ParseResponseForCert(body, cert, issuer)
	if err != nil {
		return StatusUnknown
	}
	return mapOCSPStatus(parsed.Status)
}

func mapOCSPStatus(status int) RevocationStatus {
	switch status {
	case ocsp.Good:
		return StatusGood
	case ocsp.Revoked:
		return StatusRevoked
	default:
		return StatusUnknown
	}
}

func (rc *RevocationChecker) checkCRLList(ctx context.Context, cert, issuer *x509.Certificate) RevocationStatus {
	for _, dp := range cert.CRLDistributionPoints {
		if !isHTTPURL(dp) {
			continue
		}
		if st := rc.fetchCRL(ctx, dp, cert, issuer); st != StatusUnknown {
			return st
		}
	}
	return StatusUnknown
}

func (rc *RevocationChecker) fetchCRL(ctx context.Context, urlStr string, cert, issuer *x509.Certificate) RevocationStatus {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
	if err != nil {
		return StatusUnknown
	}
	resp, err := rc.httpClient().Do(req)
	if err != nil {
		return StatusUnknown
	}
	defer closeQuietRC(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return StatusUnknown
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCRLBytes))
	if err != nil {
		return StatusUnknown
	}
	crl, err := x509.ParseRevocationList(body)
	if err != nil {
		return StatusUnknown
	}
	if issuer != nil {
		if err := crl.CheckSignatureFrom(issuer); err != nil {
			return StatusUnknown
		}
	}
	if !crl.NextUpdate.IsZero() && rc.now().After(crl.NextUpdate) {
		return StatusUnknown
	}
	return searchCRLEntries(crl, cert)
}

func searchCRLEntries(crl *x509.RevocationList, cert *x509.Certificate) RevocationStatus {
	for _, entry := range crl.RevokedCertificateEntries {
		if entry.SerialNumber != nil && entry.SerialNumber.Cmp(cert.SerialNumber) == 0 {
			return StatusRevoked
		}
	}
	return StatusGood
}

func (rc *RevocationChecker) cached(key string) (RevocationStatus, bool) {
	if rc == nil {
		return StatusUnknown, false
	}
	rc.mu.Lock()
	defer rc.mu.Unlock()
	ent, ok := rc.cache[key]
	if !ok || rc.now().After(ent.expires) {
		return StatusUnknown, false
	}
	return ent.status, true
}

func (rc *RevocationChecker) store(key string, st RevocationStatus) {
	if rc == nil {
		return
	}
	ttl := rc.TTL
	if ttl <= 0 {
		ttl = defaultRevocationTTL
	}
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if len(rc.cache) >= maxRevocationCacheLen {
		rc.cache = map[string]revocationEntry{}
	}
	rc.cache[key] = revocationEntry{status: st, expires: rc.now().Add(ttl)}
}

func certCacheKey(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

func isHTTPURL(raw string) bool {
	lower := strings.ToLower(strings.TrimSpace(raw))
	return strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")
}

func closeQuietRC(rc io.ReadCloser) {
	if err := rc.Close(); err != nil {
		return
	}
}
