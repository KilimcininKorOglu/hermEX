package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"hermex/internal/geoip"
	"hermex/internal/ssrfguard"
)

// GeoIP auto-update bounds and defaults.
const (
	DefGeoIPIntervalHours = 168
	MinGeoIPIntervalHours = 1
	MaxGeoIPIntervalHours = 720
)

// ErrInvalidGeoIPUpdateSettings reports invalid GeoIP updater configuration values.
var ErrInvalidGeoIPUpdateSettings = errors.New("directory: invalid geoip update settings")

// GeoIPUpdateSettings stores global configuration for periodic MMDB downloads.
// LicenseKey is never returned in JSON responses; HasLicenseKey reports presence.
type GeoIPUpdateSettings struct {
	Enabled          bool   `json:"enabled"`
	SourceMode       string `json:"source_mode"`
	EditionID        string `json:"edition_id"`
	AccountID        string `json:"account_id"`
	LicenseKey       string `json:"-"`
	HasLicenseKey    bool   `json:"has_license_key"`
	CustomURL        string `json:"custom_url"`
	ChecksumURL      string `json:"checksum_url"`
	ExpectedSHA256   string `json:"expected_sha256"`
	AllowInternalURL bool   `json:"allow_internal_url"`
	IntervalHours    int    `json:"interval_hours"`
	UpdatedAt        int64  `json:"updated_at"`
}

// GeoIPUpdateStatus tracks per-pod download outcomes inside a multi-pod cluster.
type GeoIPUpdateStatus struct {
	NodeID        int    `json:"node_id"`
	TargetPath    string `json:"target_path"`
	LastAttemptAt int64  `json:"last_attempt_at"`
	LastSuccessAt int64  `json:"last_success_at"`
	LastSHA256    string `json:"last_sha256"`
	LastSizeBytes int64  `json:"last_size_bytes"`
	LastError     string `json:"last_error"`
	UpdatedAt     int64  `json:"updated_at"`
}

// DefaultGeoIPUpdateSettings returns safe offline-by-default updater settings.
func DefaultGeoIPUpdateSettings() GeoIPUpdateSettings {
	return GeoIPUpdateSettings{
		Enabled:       false,
		SourceMode:    geoip.SourceMaxMind,
		EditionID:     "GeoLite2-City",
		IntervalHours: DefGeoIPIntervalHours,
	}
}

// NormalizeAndValidateGeoIPUpdateSettings validates mode, URLs, checksum requirements,
// and scheduling intervals. When enabled in custom_url mode, either checksum_url
// or expected_sha256 is mandatory (fail-closed).
func NormalizeAndValidateGeoIPUpdateSettings(s GeoIPUpdateSettings) (GeoIPUpdateSettings, error) {
	s.SourceMode = strings.ToLower(strings.TrimSpace(s.SourceMode))
	if s.SourceMode == "" {
		s.SourceMode = geoip.SourceMaxMind
	}
	s.EditionID = strings.TrimSpace(s.EditionID)
	if s.EditionID == "" {
		s.EditionID = "GeoLite2-City"
	}
	s.AccountID = strings.TrimSpace(s.AccountID)
	s.LicenseKey = strings.TrimSpace(s.LicenseKey)
	s.CustomURL = strings.TrimSpace(s.CustomURL)
	s.ChecksumURL = strings.TrimSpace(s.ChecksumURL)
	s.ExpectedSHA256 = strings.TrimSpace(s.ExpectedSHA256)
	if s.IntervalHours == 0 {
		s.IntervalHours = DefGeoIPIntervalHours
	}
	if s.IntervalHours < MinGeoIPIntervalHours || s.IntervalHours > MaxGeoIPIntervalHours {
		return GeoIPUpdateSettings{}, fmt.Errorf("%w: interval_hours must be between %d and %d", ErrInvalidGeoIPUpdateSettings, MinGeoIPIntervalHours, MaxGeoIPIntervalHours)
	}
	if s.ExpectedSHA256 != "" {
		hexStr, err := geoip.ParseSHA256Hex(s.ExpectedSHA256)
		if err != nil {
			return GeoIPUpdateSettings{}, fmt.Errorf("%w: %v", ErrInvalidGeoIPUpdateSettings, err)
		}
		s.ExpectedSHA256 = hexStr
	}
	if err := validateGeoIPSource(s); err != nil {
		return GeoIPUpdateSettings{}, err
	}
	return s, nil
}

func validateGeoIPSource(s GeoIPUpdateSettings) error {
	switch s.SourceMode {
	case geoip.SourceMaxMind:
		if !geoip.ValidEdition(s.EditionID) {
			return fmt.Errorf("%w: invalid edition_id %q", ErrInvalidGeoIPUpdateSettings, s.EditionID)
		}
		if s.Enabled && (s.AccountID == "" || s.LicenseKey == "") {
			return fmt.Errorf("%w: account_id and license_key are required when MaxMind auto-update is enabled", ErrInvalidGeoIPUpdateSettings)
		}
		return nil
	case geoip.SourceCustomURL:
		return validateGeoIPCustomURL(s)
	default:
		return fmt.Errorf("%w: invalid source_mode %q", ErrInvalidGeoIPUpdateSettings, s.SourceMode)
	}
}

func validateGeoIPCustomURL(s GeoIPUpdateSettings) error {
	if s.CustomURL != "" {
		if err := ssrfguard.ValidateURL(s.CustomURL, s.AllowInternalURL); err != nil {
			return fmt.Errorf("%w: custom_url: %v", ErrInvalidGeoIPUpdateSettings, err)
		}
	}
	if s.ChecksumURL != "" {
		if err := ssrfguard.ValidateURL(s.ChecksumURL, s.AllowInternalURL); err != nil {
			return fmt.Errorf("%w: checksum_url: %v", ErrInvalidGeoIPUpdateSettings, err)
		}
	}
	if s.Enabled {
		if s.CustomURL == "" {
			return fmt.Errorf("%w: custom_url is required when enabled", ErrInvalidGeoIPUpdateSettings)
		}
		if s.ChecksumURL == "" && s.ExpectedSHA256 == "" {
			return fmt.Errorf("%w: checksum_url or expected_sha256 is required in custom_url mode", ErrInvalidGeoIPUpdateSettings)
		}
	}
	return nil
}

// GetGeoIPUpdateSettings loads the singleton GeoIP updater configuration and
// decrypts the stored license key when key_secret is configured.
func (d *SQLDirectory) GetGeoIPUpdateSettings() (GeoIPUpdateSettings, bool, error) {
	var s GeoIPUpdateSettings
	var encKey string
	var enabled, allowInternal int
	err := d.db.QueryRow(
		`SELECT enabled, source_mode, edition_id, account_id, license_key_enc,
		        custom_url, checksum_url, expected_sha256, allow_internal_url,
		        interval_hours, updated_at
		   FROM geoip_update_settings WHERE id = 1`,
	).Scan(&enabled, &s.SourceMode, &s.EditionID, &s.AccountID, &encKey,
		&s.CustomURL, &s.ChecksumURL, &s.ExpectedSHA256, &allowInternal,
		&s.IntervalHours, &s.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultGeoIPUpdateSettings(), false, nil
	}
	if err != nil {
		return GeoIPUpdateSettings{}, false, err
	}
	s.Enabled = enabled != 0
	s.AllowInternalURL = allowInternal != 0
	if encKey != "" {
		unwrapped, uErr := d.unwrapKey(wrapGeoIPLicenseKey, encKey)
		if uErr != nil {
			return GeoIPUpdateSettings{}, true, uErr
		}
		s.LicenseKey = unwrapped.plain
		s.HasLicenseKey = unwrapped.plain != ""
	}
	return s, true, nil
}

// SetGeoIPUpdateSettings validates and stores the singleton GeoIP updater row,
// wrapping license_key under key_secret when installed.
func (d *SQLDirectory) SetGeoIPUpdateSettings(s GeoIPUpdateSettings) error {
	s, err := NormalizeAndValidateGeoIPUpdateSettings(s)
	if err != nil {
		return err
	}
	encKey, err := d.wrapKey(wrapGeoIPLicenseKey, s.LicenseKey)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Unix()
	_, err = d.db.Exec(
		`INSERT INTO geoip_update_settings
		   (id, enabled, source_mode, edition_id, account_id, license_key_enc,
		    custom_url, checksum_url, expected_sha256, allow_internal_url,
		    interval_hours, updated_at)
		 VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   enabled = VALUES(enabled),
		   source_mode = VALUES(source_mode),
		   edition_id = VALUES(edition_id),
		   account_id = VALUES(account_id),
		   license_key_enc = VALUES(license_key_enc),
		   custom_url = VALUES(custom_url),
		   checksum_url = VALUES(checksum_url),
		   expected_sha256 = VALUES(expected_sha256),
		   allow_internal_url = VALUES(allow_internal_url),
		   interval_hours = VALUES(interval_hours),
		   updated_at = VALUES(updated_at)`,
		boolToInt(s.Enabled), s.SourceMode, s.EditionID, capString(s.AccountID, 128), encKey,
		capString(s.CustomURL, 1024), capString(s.ChecksumURL, 1024), capString(s.ExpectedSHA256, 64),
		boolToInt(s.AllowInternalURL), s.IntervalHours, now)
	return err
}

// UpsertGeoIPUpdateStatus saves one pod's latest GeoIP update attempt status.
func (d *SQLDirectory) UpsertGeoIPUpdateStatus(st GeoIPUpdateStatus) error {
	if st.NodeID < 0 {
		return errors.New("directory: node_id must be non-negative")
	}
	now := time.Now().UTC().Unix()
	_, err := d.db.Exec(
		`INSERT INTO geoip_update_status
		   (node_id, target_path, last_attempt_at, last_success_at,
		    last_sha256, last_size_bytes, last_error, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   target_path = VALUES(target_path),
		   last_attempt_at = VALUES(last_attempt_at),
		   last_success_at = VALUES(last_success_at),
		   last_sha256 = VALUES(last_sha256),
		   last_size_bytes = VALUES(last_size_bytes),
		   last_error = VALUES(last_error),
		   updated_at = VALUES(updated_at)`,
		st.NodeID, capString(st.TargetPath, 512), st.LastAttemptAt, st.LastSuccessAt,
		capString(st.LastSHA256, 64), st.LastSizeBytes, capString(st.LastError, 512), now)
	return err
}

// ListGeoIPUpdateStatuses returns all pods' GeoIP update statuses ordered by node_id.
func (d *SQLDirectory) ListGeoIPUpdateStatuses() (out []GeoIPUpdateStatus, err error) {
	out = []GeoIPUpdateStatus{}
	rows, err := d.db.Query(
		`SELECT node_id, target_path, last_attempt_at, last_success_at,
		        last_sha256, last_size_bytes, last_error, updated_at
		   FROM geoip_update_status ORDER BY node_id ASC`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var st GeoIPUpdateStatus
		if err := rows.Scan(&st.NodeID, &st.TargetPath, &st.LastAttemptAt, &st.LastSuccessAt,
			&st.LastSHA256, &st.LastSizeBytes, &st.LastError, &st.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, rows.Err()
}
