package directory

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

const (
	maxEpochReasonLen = 255
	maxEpochActorLen  = 255
)

// SettingsEpoch describes the cluster-wide monotonic settings epoch row.
type SettingsEpoch struct {
	Epoch     uint64 `json:"epoch"`
	Reason    string `json:"reason"`
	UpdatedBy string `json:"updated_by"`
	UpdatedAt int64  `json:"updated_at"`
}

// GetSettingsEpoch reads the singleton settings_epoch row from the primary database.
// It never routes through the read replica so daemons never observe a stale epoch.
func (d *SQLDirectory) GetSettingsEpoch() (SettingsEpoch, error) {
	var ep SettingsEpoch
	err := d.db.QueryRow(
		`SELECT epoch, reason, updated_by, updated_at FROM settings_epoch WHERE id = 1`,
	).Scan(&ep.Epoch, &ep.Reason, &ep.UpdatedBy, &ep.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return SettingsEpoch{Epoch: 1, Reason: "initial", UpdatedBy: "system"}, nil
	}
	if err != nil {
		return SettingsEpoch{}, err
	}
	return ep, nil
}

// BumpSettingsEpoch atomically increments the singleton settings_epoch counter on
// the primary database and returns the persisted row.
func (d *SQLDirectory) BumpSettingsEpoch(reason, updatedBy string) (SettingsEpoch, error) {
	r := clipEpochField(reason, maxEpochReasonLen, "manual")
	actor := clipEpochField(updatedBy, maxEpochActorLen, "system")
	now := time.Now().Unix()
	tx, err := d.db.Begin()
	if err != nil {
		return SettingsEpoch{}, err
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			d.warn("settings_epoch.rollback", rbErr, nil)
		}
	}()
	if _, err = tx.Exec(
		`INSERT INTO settings_epoch (id, epoch, reason, updated_by, updated_at)
		 VALUES (1, 2, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   epoch = epoch + 1,
		   reason = VALUES(reason),
		   updated_by = VALUES(updated_by),
		   updated_at = VALUES(updated_at)`,
		r, actor, now,
	); err != nil {
		return SettingsEpoch{}, err
	}
	var ep SettingsEpoch
	if err = tx.QueryRow(
		`SELECT epoch, reason, updated_by, updated_at FROM settings_epoch WHERE id = 1`,
	).Scan(&ep.Epoch, &ep.Reason, &ep.UpdatedBy, &ep.UpdatedAt); err != nil {
		return SettingsEpoch{}, err
	}
	if err = tx.Commit(); err != nil {
		return SettingsEpoch{}, err
	}
	return ep, nil
}

func clipEpochField(v string, limit int, fallback string) string {
	s := strings.TrimSpace(v)
	if s == "" {
		s = fallback
	}
	runes := []rune(s)
	if len(runes) > limit {
		return string(runes[:limit])
	}
	return s
}
