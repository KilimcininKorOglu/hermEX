package geoip

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"hermex/internal/atomicfile"
	"hermex/internal/ssrfguard"
)

// Source modes and default MaxMind download configuration.
const (
	SourceMaxMind   = "maxmind"
	SourceCustomURL = "custom_url"

	MaxMindDownloadBase  = "https://download.maxmind.com/geoip/databases"
	DefaultUpdateTimeout = 2 * time.Minute
	maxChecksumBytes     = 4096
	maxDownloadRedirects = 5
	maxTarExtractRatio   = 10
)

// UpdateConfig defines one GeoIP MMDB download, verification, and reload job.
type UpdateConfig struct {
	SourceMode       string
	EditionID        string
	AccountID        string
	LicenseKey       string
	CustomURL        string
	ChecksumURL      string
	ExpectedSHA256   string
	AllowInternalURL bool
	TargetPath       string
	MaxMindBaseURL   string
	MaxDownloadBytes int64
	Timeout          time.Duration
}

// UpdateResult summarizes a verified MMDB update written to TargetPath.
type UpdateResult struct {
	TargetPath string
	SHA256     string
	SizeBytes  int64
	UpdatedAt  int64
}

// ValidEdition reports whether edition is a supported MaxMind database edition.
func ValidEdition(edition string) bool {
	switch strings.TrimSpace(edition) {
	case "GeoLite2-City", "GeoLite2-Country", "GeoIP2-City", "GeoIP2-Country", "GeoLite2-ASN":
		return true
	default:
		return false
	}
}

// ParseSHA256Hex extracts a lowercase 64-character SHA-256 hex digest from a
// plain hash or a sha256sum-style "<hash>  <filename>" string.
func ParseSHA256Hex(raw string) (string, error) {
	fields := strings.Fields(strings.TrimSpace(raw))
	if len(fields) == 0 {
		return "", errors.New("geoip: empty sha256 checksum")
	}
	hexStr := strings.ToLower(fields[0])
	if len(hexStr) != sha256.Size*2 {
		return "", fmt.Errorf("geoip: invalid sha256 length %d", len(hexStr))
	}
	if _, err := hex.DecodeString(hexStr); err != nil {
		return "", errors.New("geoip: sha256 checksum is not valid hex")
	}
	return hexStr, nil
}

// DefaultTargetPath returns the per-node fallback MMDB file path under dataDir.
func DefaultTargetPath(dataDir, sourceMode, editionID string) string {
	name := "GeoLite2-City.mmdb"
	if sourceMode == SourceMaxMind && ValidEdition(editionID) {
		name = strings.TrimSpace(editionID) + ".mmdb"
	}
	return filepath.Join(strings.TrimSpace(dataDir), "geoip", name)
}

// Update fetches an MMDB archive or file over SSRF-guarded HTTP(S), enforces
// fail-closed SHA-256 verification and MMDB header validation, writes TargetPath
// atomically, and reloads the in-memory resolver cache.
func Update(ctx context.Context, cfg UpdateConfig) (UpdateResult, error) {
	cfg = normalizeUpdateConfig(cfg)
	if cfg.TargetPath == "" {
		return UpdateResult{}, errors.New("geoip: target path is required")
	}
	client := newUpdateHTTPClient(cfg)
	dataURL, authUser, authPass, expectedHex, err := resolveDownloadSpec(ctx, client, cfg)
	if err != nil {
		return UpdateResult{}, err
	}
	raw, err := fetchBounded(ctx, client, dataURL, authUser, authPass, cfg.MaxDownloadBytes)
	if err != nil {
		return UpdateResult{}, err
	}
	actualHex := sha256Hex(raw)
	if subtle.ConstantTimeCompare([]byte(actualHex), []byte(expectedHex)) != 1 {
		return UpdateResult{}, fmt.Errorf("geoip: sha256 mismatch (got %s, want %s)", actualHex, expectedHex)
	}
	mmdbBytes, err := unpackMMDBPayload(raw, cfg.MaxDownloadBytes)
	if err != nil {
		return UpdateResult{}, err
	}
	if err := ValidateMMDB(mmdbBytes); err != nil {
		return UpdateResult{}, fmt.Errorf("geoip: downloaded database validation failed: %w", err)
	}
	if err := writeAndReloadMMDB(cfg.TargetPath, mmdbBytes); err != nil {
		return UpdateResult{}, err
	}
	return UpdateResult{
		TargetPath: cfg.TargetPath,
		SHA256:     actualHex,
		SizeBytes:  int64(len(mmdbBytes)),
		UpdatedAt:  time.Now().UTC().Unix(),
	}, nil
}

func normalizeUpdateConfig(cfg UpdateConfig) UpdateConfig {
	cfg.SourceMode = strings.ToLower(strings.TrimSpace(cfg.SourceMode))
	cfg.EditionID = strings.TrimSpace(cfg.EditionID)
	cfg.AccountID = strings.TrimSpace(cfg.AccountID)
	cfg.LicenseKey = strings.TrimSpace(cfg.LicenseKey)
	cfg.CustomURL = strings.TrimSpace(cfg.CustomURL)
	cfg.ChecksumURL = strings.TrimSpace(cfg.ChecksumURL)
	cfg.ExpectedSHA256 = strings.TrimSpace(cfg.ExpectedSHA256)
	cfg.TargetPath = strings.TrimSpace(cfg.TargetPath)
	cfg.MaxMindBaseURL = strings.TrimRight(strings.TrimSpace(cfg.MaxMindBaseURL), "/")
	if cfg.MaxMindBaseURL == "" {
		cfg.MaxMindBaseURL = MaxMindDownloadBase
	}
	if cfg.MaxDownloadBytes <= 0 || cfg.MaxDownloadBytes > maxMMDBBytes {
		cfg.MaxDownloadBytes = maxMMDBBytes
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultUpdateTimeout
	}
	return cfg
}

func resolveDownloadSpec(ctx context.Context, client *http.Client, cfg UpdateConfig) (dataURL, authUser, authPass, expectedHex string, err error) {
	switch cfg.SourceMode {
	case SourceMaxMind:
		return resolveMaxMindSpec(ctx, client, cfg)
	case SourceCustomURL:
		return resolveCustomURLSpec(ctx, client, cfg)
	default:
		return "", "", "", "", fmt.Errorf("geoip: unsupported source_mode %q", cfg.SourceMode)
	}
}

func resolveMaxMindSpec(ctx context.Context, client *http.Client, cfg UpdateConfig) (dataURL, authUser, authPass, expectedHex string, err error) {
	if !ValidEdition(cfg.EditionID) {
		return "", "", "", "", fmt.Errorf("geoip: invalid MaxMind edition_id %q", cfg.EditionID)
	}
	if cfg.AccountID == "" || cfg.LicenseKey == "" {
		return "", "", "", "", errors.New("geoip: MaxMind account_id and license_key are required")
	}
	base := cfg.MaxMindBaseURL + "/" + url.PathEscape(cfg.EditionID) + "/download"
	sumURL := base + "?suffix=tar.gz.sha256"
	dataURL = base + "?suffix=tar.gz"
	if err := ssrfguard.ValidateURL(sumURL, cfg.AllowInternalURL); err != nil {
		return "", "", "", "", err
	}
	sumBytes, err := fetchBounded(ctx, client, sumURL, cfg.AccountID, cfg.LicenseKey, maxChecksumBytes)
	if err != nil {
		return "", "", "", "", fmt.Errorf("geoip: fetch MaxMind sha256: %w", err)
	}
	expectedHex, err = ParseSHA256Hex(string(sumBytes))
	if err != nil {
		return "", "", "", "", err
	}
	return dataURL, cfg.AccountID, cfg.LicenseKey, expectedHex, nil
}

func resolveCustomURLSpec(ctx context.Context, client *http.Client, cfg UpdateConfig) (dataURL, authUser, authPass, expectedHex string, err error) {
	if err := ssrfguard.ValidateURL(cfg.CustomURL, cfg.AllowInternalURL); err != nil {
		return "", "", "", "", err
	}
	if cfg.ExpectedSHA256 != "" {
		expectedHex, err = ParseSHA256Hex(cfg.ExpectedSHA256)
		return cfg.CustomURL, "", "", expectedHex, err
	}
	if cfg.ChecksumURL == "" {
		return "", "", "", "", errors.New("geoip: custom_url requires checksum_url or expected_sha256")
	}
	if err := ssrfguard.ValidateURL(cfg.ChecksumURL, cfg.AllowInternalURL); err != nil {
		return "", "", "", "", err
	}
	sumBytes, err := fetchBounded(ctx, client, cfg.ChecksumURL, "", "", maxChecksumBytes)
	if err != nil {
		return "", "", "", "", fmt.Errorf("geoip: fetch checksum_url: %w", err)
	}
	expectedHex, err = ParseSHA256Hex(string(sumBytes))
	if err != nil {
		return "", "", "", "", err
	}
	return cfg.CustomURL, "", "", expectedHex, nil
}

func newUpdateHTTPClient(cfg UpdateConfig) *http.Client {
	return &http.Client{
		Timeout: cfg.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxDownloadRedirects {
				return errors.New("geoip: too many redirects")
			}
			if err := ssrfguard.ValidateURL(req.URL.String(), cfg.AllowInternalURL); err != nil {
				return err
			}
			// Never leak MaxMind Basic Auth credentials across redirect hosts.
			if len(via) > 0 && !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
				req.Header.Del("Authorization")
			}
			return nil
		},
		Transport: &http.Transport{
			DialContext:         ssrfguard.GuardedDial(cfg.AllowInternalURL),
			TLSHandshakeTimeout: ssrfguard.DialTimeout,
			DisableKeepAlives:   true,
		},
	}
}

func fetchBounded(ctx context.Context, client *http.Client, targetURL, authUser, authPass string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	if authUser != "" || authPass != "" {
		req.SetBasicAuth(authUser, authPass)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	return readBoundedHTTPBody(resp, maxBytes)
}

func readBoundedHTTPBody(resp *http.Response, maxBytes int64) ([]byte, error) {
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	closeErr := resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("geoip: unexpected HTTP status %d", resp.StatusCode)
	}
	if readErr != nil {
		return nil, errors.Join(readErr, closeErr)
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("geoip: download exceeds %d byte limit", maxBytes)
	}
	return data, nil
}

func unpackMMDBPayload(raw []byte, maxBytes int64) ([]byte, error) {
	if !bytes.HasPrefix(raw, []byte{0x1f, 0x8b}) {
		return raw, nil
	}
	gr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("geoip: open gzip payload: %w", err)
	}
	extracted, err := extractMMDBFromTar(gr, min(maxBytes*maxTarExtractRatio, maxMMDBBytes))
	closeErr := gr.Close()
	if err != nil {
		return nil, errors.Join(err, closeErr)
	}
	if closeErr != nil {
		return nil, closeErr
	}
	return extracted, nil
}

func extractMMDBFromTar(r io.Reader, limit int64) ([]byte, error) {
	tr := tar.NewReader(io.LimitReader(r, limit+1))
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil, errors.New("geoip: archive contains no .mmdb file")
		}
		if err != nil {
			return nil, fmt.Errorf("geoip: read tar archive: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg || !strings.HasSuffix(strings.ToLower(hdr.Name), ".mmdb") {
			continue
		}
		if hdr.Size > maxMMDBBytes {
			return nil, errors.New("geoip: extracted mmdb exceeds size limit")
		}
		data, err := io.ReadAll(io.LimitReader(tr, maxMMDBBytes+1))
		if err != nil {
			return nil, fmt.Errorf("geoip: extract mmdb entry: %w", err)
		}
		if int64(len(data)) > maxMMDBBytes {
			return nil, errors.New("geoip: extracted mmdb exceeds size limit")
		}
		return data, nil
	}
}

func writeAndReloadMMDB(targetPath string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(targetPath), 0o750); err != nil {
		return fmt.Errorf("geoip: create target dir: %w", err)
	}
	if err := atomicfile.WriteFile(targetPath, data, 0o644); err != nil {
		return fmt.Errorf("geoip: write target mmdb: %w", err)
	}
	return Reload(targetPath)
}

func sha256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
