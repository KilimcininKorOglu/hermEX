package directory

import (
	"database/sql"
	"errors"
	"time"
)

// TLSRPTReportSettings is the operator switch for sending daily SMTP TLS-RPT
// aggregate reports (RFC 8460) to recipient domains publishing _smtp._tls policies.
// A missing row means on (matching the pre-existing always-on behavior).
type TLSRPTReportSettings struct {
	Enabled bool `json:"enabled"`
}

// GetTLSRPTReportSettings returns the stored switch and whether a row has been
// saved. When none exists, found is false and Enabled defaults to true.
func (d *SQLDirectory) GetTLSRPTReportSettings() (TLSRPTReportSettings, bool, error) {
	var s TLSRPTReportSettings
	err := d.db.QueryRow(`SELECT enabled FROM tlsrpt_report_settings WHERE id = 1`).Scan(&s.Enabled)
	if errors.Is(err, sql.ErrNoRows) {
		return TLSRPTReportSettings{Enabled: true}, false, nil
	}
	if err != nil {
		return TLSRPTReportSettings{}, false, err
	}
	return s, true, nil
}

// SetTLSRPTReportSettings persists the switch, upserting the single row so the
// MTA poll observes the change on its next read.
func (d *SQLDirectory) SetTLSRPTReportSettings(s TLSRPTReportSettings) error {
	_, err := d.db.Exec(
		`INSERT INTO tlsrpt_report_settings (id, enabled, updated_at) VALUES (1, ?, ?)
		 ON DUPLICATE KEY UPDATE enabled = VALUES(enabled), updated_at = VALUES(updated_at)`,
		s.Enabled, time.Now().UnixMilli())
	return err
}
