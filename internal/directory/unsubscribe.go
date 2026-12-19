package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Policy bounds for RFC 8058 unsubscribe settings.
const (
	DefaultUnsubscribeHTTPTimeoutSec = 10
	MinUnsubscribeHTTPTimeoutSec     = 2
	MaxUnsubscribeHTTPTimeoutSec     = 30

	DefaultUnsubscribeMaxScanMessages = 2000
	MinUnsubscribeMaxScanMessages     = 100
	MaxUnsubscribeMaxScanMessages     = 10000
)

// UnsubscribeSettings stores operator policy for RFC 8058 one-click and
// RFC 2369 mailto unsubscribe operations performed by Webmail.
type UnsubscribeSettings struct {
	Enabled           bool  `json:"enabled"`
	AllowOneClickHTTP bool  `json:"allow_one_click_http"`
	AllowMailto       bool  `json:"allow_mailto"`
	RequireDKIM       bool  `json:"require_dkim"`
	HTTPTimeoutSec    int   `json:"http_timeout_sec"`
	MaxScanMessages   int   `json:"max_scan_messages"`
	AllowInternalHTTP bool  `json:"allow_internal_http"`
	UpdatedAt         int64 `json:"updated_at"`
}

// DefaultUnsubscribeSettings returns safe defaults matching strict RFC 8058.
func DefaultUnsubscribeSettings() UnsubscribeSettings {
	return UnsubscribeSettings{
		Enabled:           true,
		AllowOneClickHTTP: true,
		AllowMailto:       true,
		RequireDKIM:       true,
		HTTPTimeoutSec:    DefaultUnsubscribeHTTPTimeoutSec,
		MaxScanMessages:   DefaultUnsubscribeMaxScanMessages,
		AllowInternalHTTP: false,
	}
}

// ValidateUnsubscribeSettings checks numeric policy bounds.
func ValidateUnsubscribeSettings(s UnsubscribeSettings) error {
	if s.HTTPTimeoutSec < MinUnsubscribeHTTPTimeoutSec || s.HTTPTimeoutSec > MaxUnsubscribeHTTPTimeoutSec {
		return fmt.Errorf("directory: http_timeout_sec must be between %d and %d", MinUnsubscribeHTTPTimeoutSec, MaxUnsubscribeHTTPTimeoutSec)
	}
	if s.MaxScanMessages < MinUnsubscribeMaxScanMessages || s.MaxScanMessages > MaxUnsubscribeMaxScanMessages {
		return fmt.Errorf("directory: max_scan_messages must be between %d and %d", MinUnsubscribeMaxScanMessages, MaxUnsubscribeMaxScanMessages)
	}
	return nil
}

// GetUnsubscribeSettings reads the global unsubscribe policy row, returning
// defaults and found=false when no row has been persisted yet.
func (d *SQLDirectory) GetUnsubscribeSettings() (UnsubscribeSettings, bool, error) {
	var s UnsubscribeSettings
	err := d.db.QueryRow(
		`SELECT enabled, allow_one_click_http, allow_mailto, require_dkim,
		        http_timeout_sec, max_scan_messages, allow_internal_http, updated_at
		   FROM unsubscribe_settings WHERE id = 1`,
	).Scan(
		&s.Enabled, &s.AllowOneClickHTTP, &s.AllowMailto, &s.RequireDKIM,
		&s.HTTPTimeoutSec, &s.MaxScanMessages, &s.AllowInternalHTTP, &s.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultUnsubscribeSettings(), false, nil
	}
	if err != nil {
		return DefaultUnsubscribeSettings(), false, err
	}
	return s, true, nil
}

// SetUnsubscribeSettings validates and upserts the global unsubscribe policy.
func (d *SQLDirectory) SetUnsubscribeSettings(s UnsubscribeSettings) error {
	if err := ValidateUnsubscribeSettings(s); err != nil {
		return err
	}
	_, err := d.db.Exec(
		`INSERT INTO unsubscribe_settings (
		   id, enabled, allow_one_click_http, allow_mailto, require_dkim,
		   http_timeout_sec, max_scan_messages, allow_internal_http, updated_at
		 ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   enabled = VALUES(enabled),
		   allow_one_click_http = VALUES(allow_one_click_http),
		   allow_mailto = VALUES(allow_mailto),
		   require_dkim = VALUES(require_dkim),
		   http_timeout_sec = VALUES(http_timeout_sec),
		   max_scan_messages = VALUES(max_scan_messages),
		   allow_internal_http = VALUES(allow_internal_http),
		   updated_at = VALUES(updated_at)`,
		s.Enabled, s.AllowOneClickHTTP, s.AllowMailto, s.RequireDKIM,
		s.HTTPTimeoutSec, s.MaxScanMessages, s.AllowInternalHTTP, time.Now().Unix(),
	)
	return err
}
