package directory

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// MaxLMTPAllowedCIDRs bounds the client allowlist entries persisted in lmtp_settings.
const MaxLMTPAllowedCIDRs = 256

// LMTPSettings holds DB-backed runtime policy for the RFC 2033 LMTP listener.
type LMTPSettings struct {
	Enabled      bool     `json:"enabled"`
	AuthRequired bool     `json:"auth_required"`
	RequireTLS   bool     `json:"require_tls"`
	AllowedCIDRs []string `json:"allowed_cidrs"`
}

// DefaultLMTPSettings returns fail-closed defaults for the LMTP listener.
func DefaultLMTPSettings() LMTPSettings {
	return LMTPSettings{
		Enabled:      false,
		AuthRequired: true,
		RequireTLS:   true,
		AllowedCIDRs: []string{},
	}
}

// NormalizeLMTPSettings trims entries, drops blanks, and ensures a non-nil slice.
func NormalizeLMTPSettings(s LMTPSettings) LMTPSettings {
	out := make([]string, 0, len(s.AllowedCIDRs))
	seen := make(map[string]struct{}, len(s.AllowedCIDRs))
	for _, raw := range s.AllowedCIDRs {
		c := strings.TrimSpace(raw)
		if c == "" {
			continue
		}
		if _, dup := seen[c]; dup {
			continue
		}
		seen[c] = struct{}{}
		out = append(out, c)
	}
	s.AllowedCIDRs = out
	return s
}

// ValidateLMTPSettings validates CIDR syntax and allowlist bounds before persisting.
func ValidateLMTPSettings(s LMTPSettings) error {
	s = NormalizeLMTPSettings(s)
	if len(s.AllowedCIDRs) > MaxLMTPAllowedCIDRs {
		return fmt.Errorf("directory: lmtp allowed_cidrs exceeds maximum of %d", MaxLMTPAllowedCIDRs)
	}
	for _, raw := range s.AllowedCIDRs {
		if _, _, err := net.ParseCIDR(raw); err != nil {
			return fmt.Errorf("directory: invalid lmtp allowed CIDR %q", raw)
		}
	}
	return nil
}

// GetLMTPSettings reads the singleton LMTP server policy row.
func (d *SQLDirectory) GetLMTPSettings() (LMTPSettings, bool, error) {
	var s LMTPSettings
	var en, authReq, reqTLS int
	var cidrsJSON string
	err := d.db.QueryRow(
		`SELECT enabled, auth_required, require_tls, allowed_cidrs_json
		   FROM lmtp_settings WHERE id = 1`,
	).Scan(&en, &authReq, &reqTLS, &cidrsJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultLMTPSettings(), false, nil
	}
	if err != nil {
		return LMTPSettings{}, false, err
	}
	s.Enabled = en != 0
	s.AuthRequired = authReq != 0
	s.RequireTLS = reqTLS != 0
	s.AllowedCIDRs = []string{}
	if strings.TrimSpace(cidrsJSON) != "" {
		if err := json.Unmarshal([]byte(cidrsJSON), &s.AllowedCIDRs); err != nil {
			return LMTPSettings{}, false, fmt.Errorf("directory: parse lmtp allowed_cidrs: %w", err)
		}
	}
	return NormalizeLMTPSettings(s), true, nil
}

// SetLMTPSettings validates and persists the singleton LMTP server policy row.
func (d *SQLDirectory) SetLMTPSettings(s LMTPSettings) error {
	s = NormalizeLMTPSettings(s)
	if err := ValidateLMTPSettings(s); err != nil {
		return err
	}
	raw, err := json.Marshal(s.AllowedCIDRs)
	if err != nil {
		return fmt.Errorf("directory: encode lmtp allowed_cidrs: %w", err)
	}
	_, err = d.db.Exec(
		`INSERT INTO lmtp_settings
		   (id, enabled, auth_required, require_tls, allowed_cidrs_json, updated_at)
		 VALUES (1, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   enabled = VALUES(enabled),
		   auth_required = VALUES(auth_required),
		   require_tls = VALUES(require_tls),
		   allowed_cidrs_json = VALUES(allowed_cidrs_json),
		   updated_at = VALUES(updated_at)`,
		boolToInt(s.Enabled), boolToInt(s.AuthRequired), boolToInt(s.RequireTLS),
		string(raw), time.Now().UnixMilli(),
	)
	return err
}
