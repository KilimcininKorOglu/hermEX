package directory

import (
	"database/sql"
	"errors"
	"time"
)

// MobileConfigSettings holds the global Apple .mobileconfig signing policy.
// When AllowUnsigned is false (the default), profile endpoints fail closed with
// HTTP 503 whenever no serving TLS certificate and private key are available.
type MobileConfigSettings struct {
	AllowUnsigned bool  `json:"allow_unsigned"`
	UpdatedAt     int64 `json:"updated_at"`
}

// GetMobileConfigSettings returns the stored .mobileconfig policy, or the
// fail-closed default when no row exists yet.
func (d *SQLDirectory) GetMobileConfigSettings() (MobileConfigSettings, bool, error) {
	var allow int
	var updatedAt int64
	err := d.db.QueryRow(`SELECT allow_unsigned, updated_at FROM mobileconfig_settings WHERE id = 1`).Scan(&allow, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return MobileConfigSettings{AllowUnsigned: false}, false, nil
	}
	if err != nil {
		return MobileConfigSettings{}, false, err
	}
	return MobileConfigSettings{
		AllowUnsigned: allow != 0,
		UpdatedAt:     updatedAt,
	}, true, nil
}

// SetMobileConfigSettings updates the global .mobileconfig signing policy.
func (d *SQLDirectory) SetMobileConfigSettings(s MobileConfigSettings) error {
	now := time.Now().UnixMilli()
	_, err := d.db.Exec(
		`INSERT INTO mobileconfig_settings (id, allow_unsigned, updated_at)
		 VALUES (1, ?, ?)
		 ON DUPLICATE KEY UPDATE allow_unsigned = VALUES(allow_unsigned), updated_at = VALUES(updated_at)`,
		boolToInt(s.AllowUnsigned), now,
	)
	return err
}
