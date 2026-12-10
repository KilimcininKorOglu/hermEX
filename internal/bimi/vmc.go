package bimi

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const maxVMCBytes = 256 * 1024

var (
	// OIDBIMIEKU is id-kp-BrandIndicatorforMessageIdentification (RFC 9399 / BIMI WG).
	OIDBIMIEKU = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 31}
	// OIDLogotypeExt is id-pe-logotype (RFC 3709 / RFC 9399).
	OIDLogotypeExt = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 12}
	// OIDSHA256 identifies SHA-256 inside LogotypeDetails.logotypeHash.
	OIDSHA256 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
)

// VerifyOptions configures BIMI VMC/CMC cryptographic validation.
type VerifyOptions struct {
	Client       *http.Client
	AuthorityURL string
	Domain       string
	ExtraRoots   []*x509.Certificate
	Now          time.Time
}

// VMCResult describes a cryptographically verified VMC/CMC certificate and its
// embedded SVG brand indicator.
type VMCResult struct {
	SVG       []byte
	SubjectCN string
}

// VerifyVMC fetches the PEM certificate chain at opts.AuthorityURL, validates the
// certificate chain, BIMI EKU, domain SAN, and RFC 3709/9399 logotype SVG.
func VerifyVMC(ctx context.Context, opts VerifyOptions) (VMCResult, error) {
	pemBytes, err := fetchVMCChain(ctx, opts.Client, opts.AuthorityURL)
	if err != nil {
		return VMCResult{}, err
	}
	leaf, interPool, err := parseVMCPEM(pemBytes)
	if err != nil {
		return VMCResult{}, err
	}
	if err := verifyVMCChain(leaf, interPool, opts.ExtraRoots, opts.Domain, opts.Now); err != nil {
		return VMCResult{}, err
	}
	if !hasBIMIEKU(leaf) {
		return VMCResult{}, errors.New("bimi: VMC missing required BIMI Extended Key Usage")
	}
	svg, err := extractAndVerifyLogotype(leaf)
	if err != nil {
		return VMCResult{}, err
	}
	return VMCResult{SVG: svg, SubjectCN: leaf.Subject.CommonName}, nil
}

func fetchVMCChain(ctx context.Context, client *http.Client, rawURL string) ([]byte, error) {
	if !isHTTPSURL(rawURL) {
		return nil, errors.New("bimi: invalid VMC authority URL")
	}
	if client == nil {
		client = SafeClient()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer closeBodyQuiet(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("bimi: VMC HTTP status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxVMCBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxVMCBytes {
		return nil, errors.New("bimi: VMC payload exceeds size limit")
	}
	return data, nil
}

func closeBodyQuiet(rc io.ReadCloser) {
	if err := rc.Close(); err != nil {
		return
	}
}

func parseVMCPEM(pemBytes []byte) (*x509.Certificate, *x509.CertPool, error) {
	var certs []*x509.Certificate
	rest := pemBytes
	for len(rest) > 0 {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("bimi: parse VMC certificate: %w", err)
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, nil, errors.New("bimi: VMC contains no CERTIFICATE block")
	}
	inter := x509.NewCertPool()
	for idx := 1; idx < len(certs); idx++ {
		inter.AddCert(certs[idx])
	}
	return certs[0], inter, nil
}

func verifyVMCChain(leaf *x509.Certificate, inter *x509.CertPool, extraRoots []*x509.Certificate, domain string, now time.Time) error {
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	for _, r := range extraRoots {
		if r != nil {
			roots.AddCert(r)
		}
	}
	if now.IsZero() {
		now = time.Now()
	}
	opts := x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		CurrentTime:   now,
		DNSName:       strings.TrimSuffix(strings.TrimSpace(domain), "."),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}
	chains, err := leaf.Verify(opts)
	if err != nil || len(chains) == 0 {
		return fmt.Errorf("bimi: VMC chain/domain verification failed: %w", err)
	}
	return nil
}

func hasBIMIEKU(leaf *x509.Certificate) bool {
	for _, oid := range leaf.UnknownExtKeyUsage {
		if oid.Equal(OIDBIMIEKU) {
			return true
		}
	}
	return false
}

type asn1LogotypeDetails struct {
	MediaType    string
	LogotypeHash []asn1HashAndValue
	LogotypeURI  []string
}

type asn1HashAndValue struct {
	HashAlg   asn1AlgorithmID
	HashValue []byte
}

type asn1AlgorithmID struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

func extractAndVerifyLogotype(leaf *x509.Certificate) ([]byte, error) {
	extVal := findExtensionValue(leaf, OIDLogotypeExt)
	if len(extVal) == 0 {
		return nil, errors.New("bimi: VMC missing Logotype extension")
	}
	details, err := parseLogotypeDetails(extVal)
	if err != nil {
		return nil, err
	}
	svg, err := decodeDataURIImage(details.LogotypeURI)
	if err != nil {
		return nil, err
	}
	if err := verifyLogotypeHash(details.LogotypeHash, svg); err != nil {
		return nil, err
	}
	if err := ValidateSVGTinyPS(svg); err != nil {
		return nil, err
	}
	return svg, nil
}

func findExtensionValue(cert *x509.Certificate, oid asn1.ObjectIdentifier) []byte {
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(oid) {
			return ext.Value
		}
	}
	return nil
}

func parseLogotypeDetails(extVal []byte) (asn1LogotypeDetails, error) {
	var seq asn1.RawValue
	rest, err := asn1.Unmarshal(extVal, &seq)
	if err != nil || len(rest) > 0 || seq.Tag != asn1.TagSequence {
		return asn1LogotypeDetails{}, errors.New("bimi: malformed LogotypeExtn sequence")
	}
	subjectInfoBytes, found := findContextTag(seq.Bytes, 2)
	if !found {
		return asn1LogotypeDetails{}, errors.New("bimi: VMC LogotypeExtn missing subjectLogo")
	}
	dataBytes, err := unwrapLogotypeDirect(subjectInfoBytes)
	if err != nil {
		return asn1LogotypeDetails{}, err
	}
	return extractFirstImageDetails(dataBytes)
}

func findContextTag(raw []byte, targetTag int) ([]byte, bool) {
	cur := raw
	for len(cur) > 0 {
		var el asn1.RawValue
		var err error
		cur, err = asn1.Unmarshal(cur, &el)
		if err != nil {
			return nil, false
		}
		if el.Class == asn1.ClassContextSpecific && el.Tag == targetTag {
			return el.Bytes, true
		}
	}
	return nil, false
}

func unwrapLogotypeDirect(infoBytes []byte) ([]byte, error) {
	var direct asn1.RawValue
	if rest, err := asn1.Unmarshal(infoBytes, &direct); err != nil || len(rest) > 0 {
		return nil, errors.New("bimi: malformed LogotypeInfo")
	}
	if direct.Class != asn1.ClassContextSpecific || direct.Tag != 0 {
		return nil, errors.New("bimi: VMC LogotypeInfo must use direct [0]")
	}
	// If direct was encoded EXPLICIT rather than IMPLICIT, unwrap its single inner SEQUENCE.
	var inner asn1.RawValue
	if rest, err := asn1.Unmarshal(direct.Bytes, &inner); err == nil && len(rest) == 0 && inner.Tag == asn1.TagSequence && !hasImageSequenceOnly(direct.Bytes) {
		return inner.Bytes, nil
	}
	return direct.Bytes, nil
}

func hasImageSequenceOnly(raw []byte) bool {
	var first asn1.RawValue
	if rest, err := asn1.Unmarshal(raw, &first); err != nil || first.Tag != asn1.TagSequence {
		return false
	} else if len(rest) == 0 {
		var nested asn1.RawValue
		nrest, nerr := asn1.Unmarshal(first.Bytes, &nested)
		return nerr == nil && nested.Tag == asn1.TagSequence && len(nrest) >= 0
	}
	return false
}

func extractFirstImageDetails(dataBytes []byte) (asn1LogotypeDetails, error) {
	var imagesSeq asn1.RawValue
	if _, err := asn1.Unmarshal(dataBytes, &imagesSeq); err != nil || imagesSeq.Tag != asn1.TagSequence {
		return asn1LogotypeDetails{}, errors.New("bimi: malformed LogotypeData images")
	}
	var imgSeq asn1.RawValue
	if _, err := asn1.Unmarshal(imagesSeq.Bytes, &imgSeq); err != nil || imgSeq.Tag != asn1.TagSequence {
		return asn1LogotypeDetails{}, errors.New("bimi: malformed LogotypeImage")
	}
	var details asn1LogotypeDetails
	if _, err := asn1.Unmarshal(imgSeq.Bytes, &details); err != nil {
		return asn1LogotypeDetails{}, fmt.Errorf("bimi: parse LogotypeDetails: %w", err)
	}
	return details, nil
}

func decodeDataURIImage(uris []string) ([]byte, error) {
	for _, raw := range uris {
		data, matched, err := tryDecodeSVGDataURI(raw)
		if err != nil {
			return nil, err
		}
		if matched {
			return data, nil
		}
	}
	return nil, errors.New("bimi: VMC missing inline SVG data URI")
}

func tryDecodeSVGDataURI(raw string) ([]byte, bool, error) {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(strings.ToLower(trimmed), "data:") {
		return nil, false, nil
	}
	meta, payload, ok := strings.Cut(trimmed[5:], ",")
	if !ok {
		return nil, true, errors.New("bimi: malformed logotype data URI")
	}
	lowerMeta := strings.ToLower(meta)
	if !strings.Contains(lowerMeta, "image/svg+xml") || !strings.Contains(lowerMeta, ";base64") {
		return nil, false, nil
	}
	rawBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(payload))
	if err != nil {
		return nil, true, fmt.Errorf("bimi: decode logotype base64: %w", err)
	}
	if len(rawBytes) >= 2 && rawBytes[0] == 0x1f && rawBytes[1] == 0x8b {
		svg, gErr := gunzipBounded(rawBytes)
		return svg, true, gErr
	}
	return rawBytes, true, nil
}

func gunzipBounded(raw []byte) ([]byte, error) {
	gr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("bimi: gzip reader: %w", err)
	}
	defer func() {
		if cerr := gr.Close(); cerr != nil {
			return
		}
	}()
	out, err := io.ReadAll(io.LimitReader(gr, MaxSVGTinyPSBytes+1))
	if err != nil {
		return nil, err
	}
	if len(out) > MaxSVGTinyPSBytes {
		return nil, errors.New("bimi: decompressed VMC SVG exceeds size limit")
	}
	return out, nil
}

func verifyLogotypeHash(hashes []asn1HashAndValue, svg []byte) error {
	sum := sha256.Sum256(svg)
	lfSum := sha256.Sum256(bytes.ReplaceAll(svg, []byte("\r\n"), []byte("\n")))
	for idx := range hashes {
		h := hashes[idx]
		if !h.HashAlg.Algorithm.Equal(OIDSHA256) {
			continue
		}
		if bytes.Equal(h.HashValue, sum[:]) || bytes.Equal(h.HashValue, lfSum[:]) {
			return nil
		}
		return errors.New("bimi: VMC SVG SHA-256 hash mismatch")
	}
	if len(hashes) > 0 {
		return errors.New("bimi: VMC LogotypeDetails contains no supported SHA-256 hash")
	}
	return nil
}
