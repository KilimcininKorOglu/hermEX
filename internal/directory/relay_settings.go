package directory

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

// Default relay lane weights and per-lane retry backoffs.
const (
	DefaultRelayBackoffSeconds = 300
	DefaultRelayMaxAttempts    = 10
	DefaultLaneHighWeight      = 60
	DefaultLaneNormalWeight    = 30
	DefaultLaneBulkWeight      = 10
	DefaultHighBackoffSeconds  = 60
	DefaultBulkBackoffSeconds  = 900
)

// RelaySettings is the operator-editable outbound delivery retry and RFC 6710
// priority-lane policy. It is stored as a single row; the MTA polls it and
// applies changes without a restart.
type RelaySettings struct {
	BackoffSeconds     int `json:"backoff_seconds"`
	MaxAttempts        int `json:"max_attempts"`
	DSNDelaySeconds    int `json:"dsn_delay_seconds"`
	LaneHighWeight     int `json:"lane_high_weight"`
	LaneNormalWeight   int `json:"lane_normal_weight"`
	LaneBulkWeight     int `json:"lane_bulk_weight"`
	HighBackoffSeconds int `json:"high_backoff_seconds"`
	BulkBackoffSeconds int `json:"bulk_backoff_seconds"`
}

// NormalizeRelaySettings fills unset lane weights and per-lane backoffs with defaults.
func NormalizeRelaySettings(s RelaySettings) RelaySettings {
	if s.LaneHighWeight == 0 && s.LaneNormalWeight == 0 && s.LaneBulkWeight == 0 {
		s.LaneHighWeight = DefaultLaneHighWeight
		s.LaneNormalWeight = DefaultLaneNormalWeight
		s.LaneBulkWeight = DefaultLaneBulkWeight
	}
	if s.HighBackoffSeconds <= 0 {
		s.HighBackoffSeconds = DefaultHighBackoffSeconds
	}
	if s.BulkBackoffSeconds <= 0 {
		s.BulkBackoffSeconds = DefaultBulkBackoffSeconds
	}
	return s
}

// ValidateRelaySettings checks bounds on retry counts, backoffs, and lane weights.
func ValidateRelaySettings(s RelaySettings) error {
	if s.BackoffSeconds < 1 || s.MaxAttempts < 1 {
		return errors.New("directory: the relay backoff and attempt count must be at least 1")
	}
	if s.DSNDelaySeconds < 0 {
		return errors.New("directory: the DSN delay interval cannot be negative")
	}
	if s.LaneHighWeight < 0 || s.LaneNormalWeight < 0 || s.LaneBulkWeight < 0 {
		return errors.New("directory: relay lane weights cannot be negative")
	}
	if s.LaneHighWeight+s.LaneNormalWeight+s.LaneBulkWeight <= 0 {
		return errors.New("directory: at least one relay lane weight must be greater than zero")
	}
	if s.HighBackoffSeconds < 1 || s.BulkBackoffSeconds < 1 {
		return errors.New("directory: per-lane backoff seconds must be at least 1")
	}
	return nil
}

// GetRelaySettings returns the stored relay settings and whether a row has been saved.
// When none has, found is false and the caller keeps the relay worker's built-in defaults.
func (d *SQLDirectory) GetRelaySettings() (RelaySettings, bool, error) {
	var s RelaySettings
	err := d.db.QueryRow(`
		SELECT backoff_seconds, max_attempts, dsn_delay_seconds,
		       lane_high_weight, lane_normal_weight, lane_bulk_weight,
		       high_backoff_seconds, bulk_backoff_seconds
		  FROM relay_settings WHERE id = 1`).
		Scan(
			&s.BackoffSeconds, &s.MaxAttempts, &s.DSNDelaySeconds,
			&s.LaneHighWeight, &s.LaneNormalWeight, &s.LaneBulkWeight,
			&s.HighBackoffSeconds, &s.BulkBackoffSeconds,
		)
	if errors.Is(err, sql.ErrNoRows) {
		return RelaySettings{}, false, nil
	}
	if err != nil {
		return RelaySettings{}, false, err
	}
	return NormalizeRelaySettings(s), true, nil
}

// SetRelaySettings persists the relay settings, upserting the single row so the MTA's
// poll observes the change and applies it without a restart.
func (d *SQLDirectory) SetRelaySettings(s RelaySettings) error {
	s = NormalizeRelaySettings(s)
	if err := ValidateRelaySettings(s); err != nil {
		return err
	}
	_, err := d.db.Exec(
		`INSERT INTO relay_settings (
			id, backoff_seconds, max_attempts, dsn_delay_seconds,
			lane_high_weight, lane_normal_weight, lane_bulk_weight,
			high_backoff_seconds, bulk_backoff_seconds, updated_at
		) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
			backoff_seconds = VALUES(backoff_seconds),
			max_attempts = VALUES(max_attempts),
			dsn_delay_seconds = VALUES(dsn_delay_seconds),
			lane_high_weight = VALUES(lane_high_weight),
			lane_normal_weight = VALUES(lane_normal_weight),
			lane_bulk_weight = VALUES(lane_bulk_weight),
			high_backoff_seconds = VALUES(high_backoff_seconds),
			bulk_backoff_seconds = VALUES(bulk_backoff_seconds),
			updated_at = VALUES(updated_at)`,
		s.BackoffSeconds, s.MaxAttempts, s.DSNDelaySeconds,
		s.LaneHighWeight, s.LaneNormalWeight, s.LaneBulkWeight,
		s.HighBackoffSeconds, s.BulkBackoffSeconds, time.Now().UnixMilli())
	return err
}

// DomainDefaultRelayPriority returns the configured default RFC 6710 MT-PRIORITY
// for domain (or ok=false when unset).
func (d *SQLDirectory) DomainDefaultRelayPriority(domain string) (int, bool, error) {
	name := strings.ToLower(strings.TrimSpace(domain))
	if name == "" {
		return 0, false, nil
	}
	var prio sql.NullInt64
	err := d.db.QueryRow(`SELECT default_relay_priority FROM domains WHERE domainname = ?`, name).Scan(&prio)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	if !prio.Valid {
		return 0, false, nil
	}
	return int(prio.Int64), true, nil
}
