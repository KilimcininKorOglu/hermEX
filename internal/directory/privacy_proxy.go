package directory

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Policy bounds for Webmail privacy image proxy and tracker blocker settings.
const (
	DefaultPrivacyMaxImageBytes  = 5 << 20
	MinPrivacyMaxImageBytes      = 65536
	MaxPrivacyMaxImageBytes      = 20 << 20
	DefaultPrivacyHTTPTimeoutSec = 10
	MinPrivacyHTTPTimeoutSec     = 2
	MaxPrivacyHTTPTimeoutSec     = 30
	DefaultPrivacyCacheTTLSec    = 3600
	MaxPrivacyCacheTTLSec        = 86400
	MaxPrivacyCustomDomains      = 200
)

// PrivacyProxySettings stores global operator controls for Webmail remote image
// proxying, tracking-pixel blocking, and URL tracking-parameter stripping.
type PrivacyProxySettings struct {
	Enabled             bool     `json:"enabled"`
	ProxyRemoteImages   bool     `json:"proxy_remote_images"`
	BlockTrackers       bool     `json:"block_trackers"`
	Block1x1AtFetch     bool     `json:"block_1x1_at_fetch"`
	StripTrackingParams bool     `json:"strip_tracking_params"`
	MaxImageBytes       int      `json:"max_image_bytes"`
	HTTPTimeoutSec      int      `json:"http_timeout_sec"`
	CacheTTLSec         int      `json:"cache_ttl_sec"`
	AllowInternalHTTP   bool     `json:"allow_internal_http"`
	CustomBlockDomains  []string `json:"custom_block_domains"`
	CustomAllowDomains  []string `json:"custom_allow_domains"`
	UpdatedAt           int64    `json:"updated_at"`
}

// DefaultPrivacyProxySettings returns safe privacy-first defaults.
func DefaultPrivacyProxySettings() PrivacyProxySettings {
	return PrivacyProxySettings{
		Enabled:             true,
		ProxyRemoteImages:   true,
		BlockTrackers:       true,
		Block1x1AtFetch:     true,
		StripTrackingParams: true,
		MaxImageBytes:       DefaultPrivacyMaxImageBytes,
		HTTPTimeoutSec:      DefaultPrivacyHTTPTimeoutSec,
		CacheTTLSec:         DefaultPrivacyCacheTTLSec,
		AllowInternalHTTP:   false,
		CustomBlockDomains:  []string{},
		CustomAllowDomains:  []string{},
	}
}

// ValidatePrivacyProxySettings checks numeric bounds and custom domain entries.
func ValidatePrivacyProxySettings(s PrivacyProxySettings) error {
	if s.MaxImageBytes < MinPrivacyMaxImageBytes || s.MaxImageBytes > MaxPrivacyMaxImageBytes {
		return fmt.Errorf("directory: max_image_bytes must be between %d and %d", MinPrivacyMaxImageBytes, MaxPrivacyMaxImageBytes)
	}
	if s.HTTPTimeoutSec < MinPrivacyHTTPTimeoutSec || s.HTTPTimeoutSec > MaxPrivacyHTTPTimeoutSec {
		return fmt.Errorf("directory: http_timeout_sec must be between %d and %d", MinPrivacyHTTPTimeoutSec, MaxPrivacyHTTPTimeoutSec)
	}
	if s.CacheTTLSec < 0 || s.CacheTTLSec > MaxPrivacyCacheTTLSec {
		return fmt.Errorf("directory: cache_ttl_sec must be between 0 and %d", MaxPrivacyCacheTTLSec)
	}
	if err := validateDomainSlice("custom_block_domains", s.CustomBlockDomains); err != nil {
		return err
	}
	return validateDomainSlice("custom_allow_domains", s.CustomAllowDomains)
}

func validateDomainSlice(field string, domains []string) error {
	if len(domains) > MaxPrivacyCustomDomains {
		return fmt.Errorf("directory: %s exceeds %d entries", field, MaxPrivacyCustomDomains)
	}
	for i := range domains {
		d := strings.ToLower(strings.TrimSpace(domains[i]))
		if d == "" || len(d) > 253 || strings.ContainsAny(d, "/:?#@ \t\r\n") {
			return fmt.Errorf("directory: invalid domain %q in %s", domains[i], field)
		}
	}
	return nil
}

func cleanDomainSlice(domains []string) []string {
	seen := make(map[string]bool, len(domains))
	out := make([]string, 0, len(domains))
	for i := range domains {
		d := strings.ToLower(strings.TrimSpace(domains[i]))
		d = strings.TrimPrefix(d, "*.")
		d = strings.TrimPrefix(d, ".")
		d = strings.TrimSuffix(d, ".")
		if d == "" || seen[d] {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	return out
}

// GetPrivacyProxySettings reads the global privacy proxy policy row.
func (d *SQLDirectory) GetPrivacyProxySettings() (PrivacyProxySettings, bool, error) {
	var s PrivacyProxySettings
	var blockJSON, allowJSON string
	err := d.db.QueryRow(
		`SELECT enabled, proxy_remote_images, block_trackers, block_1x1_at_fetch,
		        strip_tracking_params, max_image_bytes, http_timeout_sec, cache_ttl_sec,
		        allow_internal_http, custom_block_domains, custom_allow_domains, updated_at
		   FROM privacy_proxy_settings WHERE id = 1`,
	).Scan(
		&s.Enabled, &s.ProxyRemoteImages, &s.BlockTrackers, &s.Block1x1AtFetch,
		&s.StripTrackingParams, &s.MaxImageBytes, &s.HTTPTimeoutSec, &s.CacheTTLSec,
		&s.AllowInternalHTTP, &blockJSON, &allowJSON, &s.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultPrivacyProxySettings(), false, nil
	}
	if err != nil {
		return DefaultPrivacyProxySettings(), false, err
	}
	s.CustomBlockDomains = decodeDomainList(blockJSON)
	s.CustomAllowDomains = decodeDomainList(allowJSON)
	return s, true, nil
}

func decodeDomainList(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return []string{}
	}
	var out []string
	if err := json.Unmarshal([]byte(trimmed), &out); err != nil {
		return []string{}
	}
	if out == nil {
		return []string{}
	}
	return out
}

// SetPrivacyProxySettings validates and persists the global privacy proxy policy.
func (d *SQLDirectory) SetPrivacyProxySettings(s PrivacyProxySettings) error {
	s.CustomBlockDomains = cleanDomainSlice(s.CustomBlockDomains)
	s.CustomAllowDomains = cleanDomainSlice(s.CustomAllowDomains)
	if err := ValidatePrivacyProxySettings(s); err != nil {
		return err
	}
	blockRaw, err := json.Marshal(s.CustomBlockDomains)
	if err != nil {
		return err
	}
	allowRaw, err := json.Marshal(s.CustomAllowDomains)
	if err != nil {
		return err
	}
	_, err = d.db.Exec(
		`INSERT INTO privacy_proxy_settings (
		   id, enabled, proxy_remote_images, block_trackers, block_1x1_at_fetch,
		   strip_tracking_params, max_image_bytes, http_timeout_sec, cache_ttl_sec,
		   allow_internal_http, custom_block_domains, custom_allow_domains, updated_at
		 ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   enabled = VALUES(enabled),
		   proxy_remote_images = VALUES(proxy_remote_images),
		   block_trackers = VALUES(block_trackers),
		   block_1x1_at_fetch = VALUES(block_1x1_at_fetch),
		   strip_tracking_params = VALUES(strip_tracking_params),
		   max_image_bytes = VALUES(max_image_bytes),
		   http_timeout_sec = VALUES(http_timeout_sec),
		   cache_ttl_sec = VALUES(cache_ttl_sec),
		   allow_internal_http = VALUES(allow_internal_http),
		   custom_block_domains = VALUES(custom_block_domains),
		   custom_allow_domains = VALUES(custom_allow_domains),
		   updated_at = VALUES(updated_at)`,
		s.Enabled, s.ProxyRemoteImages, s.BlockTrackers, s.Block1x1AtFetch,
		s.StripTrackingParams, s.MaxImageBytes, s.HTTPTimeoutSec, s.CacheTTLSec,
		s.AllowInternalHTTP, string(blockRaw), string(allowRaw), time.Now().Unix(),
	)
	return err
}
