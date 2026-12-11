package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ClusterHASettings holds live-polled cluster health probing, circuit-breaker,
// failover, and pod weight rebalancing thresholds stored in MariaDB.
type ClusterHASettings struct {
	ProbeIntervalSeconds     int   `json:"probe_interval_seconds"`
	ProbeTimeoutMS           int   `json:"probe_timeout_ms"`
	FailureThreshold         int   `json:"failure_threshold"`
	RecoveryCooldownSeconds  int   `json:"recovery_cooldown_seconds"`
	HalfOpenMaxProbes        int   `json:"half_open_max_probes"`
	AutoFailoverEnabled      bool  `json:"auto_failover_enabled"`
	MaxFailoverLagSeconds    int   `json:"max_failover_lag_seconds"`
	AutoRebalanceEnabled     bool  `json:"auto_rebalance_enabled"`
	RebalanceThresholdPct    int   `json:"rebalance_threshold_pct"`
	RebalanceCooldownSeconds int   `json:"rebalance_cooldown_seconds"`
	RebalanceMaxConcurrent   int   `json:"rebalance_max_concurrent"`
	LastRebalanceAt          int64 `json:"last_rebalance_at"`
	UpdatedAt                int64 `json:"updated_at"`
}

// DefaultClusterHASettings returns safe operator defaults for ClusterHASettings.
func DefaultClusterHASettings() ClusterHASettings {
	return ClusterHASettings{
		ProbeIntervalSeconds:     10,
		ProbeTimeoutMS:           2500,
		FailureThreshold:         3,
		RecoveryCooldownSeconds:  30,
		HalfOpenMaxProbes:        2,
		AutoFailoverEnabled:      false,
		MaxFailoverLagSeconds:    60,
		AutoRebalanceEnabled:     false,
		RebalanceThresholdPct:    20,
		RebalanceCooldownSeconds: 3600,
		RebalanceMaxConcurrent:   2,
	}
}

// ValidateClusterHASettings enforces safe operational bounds on HA parameters.
func ValidateClusterHASettings(s ClusterHASettings) error {
	if err := validateClusterProbeBounds(s); err != nil {
		return err
	}
	return validateClusterHAPlanBounds(s)
}

func validateClusterProbeBounds(s ClusterHASettings) error {
	bounds := []struct {
		name     string
		val, min int
		max      int
	}{
		{"probe_interval_seconds", s.ProbeIntervalSeconds, 2, 300},
		{"probe_timeout_ms", s.ProbeTimeoutMS, 200, 30000},
		{"failure_threshold", s.FailureThreshold, 1, 20},
		{"recovery_cooldown_seconds", s.RecoveryCooldownSeconds, 5, 3600},
		{"half_open_max_probes", s.HalfOpenMaxProbes, 1, 10},
	}
	for i := range bounds {
		b := bounds[i]
		if b.val < b.min || b.val > b.max {
			return fmt.Errorf("directory: %s %d must be %d..%d", b.name, b.val, b.min, b.max)
		}
	}
	return nil
}

func validateClusterHAPlanBounds(s ClusterHASettings) error {
	if s.MaxFailoverLagSeconds < 0 || s.MaxFailoverLagSeconds > 86400 {
		return fmt.Errorf("directory: max_failover_lag_seconds %d must be 0..86400", s.MaxFailoverLagSeconds)
	}
	if s.RebalanceThresholdPct < 5 || s.RebalanceThresholdPct > 100 {
		return fmt.Errorf("directory: rebalance_threshold_pct %d must be 5..100", s.RebalanceThresholdPct)
	}
	if s.RebalanceCooldownSeconds < 60 || s.RebalanceCooldownSeconds > 604800 {
		return fmt.Errorf("directory: rebalance_cooldown_seconds %d must be 60..604800", s.RebalanceCooldownSeconds)
	}
	if s.RebalanceMaxConcurrent < 1 || s.RebalanceMaxConcurrent > 10 {
		return fmt.Errorf("directory: rebalance_max_concurrent %d must be 1..10", s.RebalanceMaxConcurrent)
	}
	return nil
}

// GetClusterHASettings reads the singleton HA settings row, falling back to
// DefaultClusterHASettings when no persisted row exists.
func (d *SQLDirectory) GetClusterHASettings() (ClusterHASettings, error) {
	var s ClusterHASettings
	var afInt, arInt int
	err := d.db.QueryRow(
		`SELECT probe_interval_seconds, probe_timeout_ms, failure_threshold,
		        recovery_cooldown_seconds, half_open_max_probes, auto_failover_enabled,
		        max_failover_lag_seconds, auto_rebalance_enabled, rebalance_threshold_pct,
		        rebalance_cooldown_seconds, rebalance_max_concurrent, last_rebalance_at, updated_at
		   FROM cluster_ha_settings WHERE id = 1`,
	).Scan(
		&s.ProbeIntervalSeconds, &s.ProbeTimeoutMS, &s.FailureThreshold,
		&s.RecoveryCooldownSeconds, &s.HalfOpenMaxProbes, &afInt,
		&s.MaxFailoverLagSeconds, &arInt, &s.RebalanceThresholdPct,
		&s.RebalanceCooldownSeconds, &s.RebalanceMaxConcurrent, &s.LastRebalanceAt, &s.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultClusterHASettings(), nil
	}
	if err != nil {
		return ClusterHASettings{}, err
	}
	s.AutoFailoverEnabled = afInt != 0
	s.AutoRebalanceEnabled = arInt != 0
	return s, nil
}

// SetClusterHASettings validates and persists the singleton HA settings row.
func (d *SQLDirectory) SetClusterHASettings(s ClusterHASettings) error {
	if err := ValidateClusterHASettings(s); err != nil {
		return err
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`INSERT INTO cluster_ha_settings (
			id, probe_interval_seconds, probe_timeout_ms, failure_threshold,
			recovery_cooldown_seconds, half_open_max_probes, auto_failover_enabled,
			max_failover_lag_seconds, auto_rebalance_enabled, rebalance_threshold_pct,
			rebalance_cooldown_seconds, rebalance_max_concurrent, last_rebalance_at, updated_at
		) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			probe_interval_seconds = VALUES(probe_interval_seconds),
			probe_timeout_ms = VALUES(probe_timeout_ms),
			failure_threshold = VALUES(failure_threshold),
			recovery_cooldown_seconds = VALUES(recovery_cooldown_seconds),
			half_open_max_probes = VALUES(half_open_max_probes),
			auto_failover_enabled = VALUES(auto_failover_enabled),
			max_failover_lag_seconds = VALUES(max_failover_lag_seconds),
			auto_rebalance_enabled = VALUES(auto_rebalance_enabled),
			rebalance_threshold_pct = VALUES(rebalance_threshold_pct),
			rebalance_cooldown_seconds = VALUES(rebalance_cooldown_seconds),
			rebalance_max_concurrent = VALUES(rebalance_max_concurrent),
			updated_at = VALUES(updated_at)`,
		s.ProbeIntervalSeconds, s.ProbeTimeoutMS, s.FailureThreshold,
		s.RecoveryCooldownSeconds, s.HalfOpenMaxProbes, boolToInt(s.AutoFailoverEnabled),
		s.MaxFailoverLagSeconds, boolToInt(s.AutoRebalanceEnabled), s.RebalanceThresholdPct,
		s.RebalanceCooldownSeconds, s.RebalanceMaxConcurrent, s.LastRebalanceAt, now,
	)
	if err != nil || res == nil {
		return fmt.Errorf("directory: save cluster ha settings: err=%v res=%v", err, res)
	}
	return nil
}

// RecordLastRebalanceAt stamps last_rebalance_at on the singleton HA settings row.
func (d *SQLDirectory) RecordLastRebalanceAt(ts int64) error {
	if ts <= 0 {
		ts = time.Now().Unix()
	}
	def := DefaultClusterHASettings()
	res, err := d.db.Exec(
		`INSERT INTO cluster_ha_settings (
			id, probe_interval_seconds, probe_timeout_ms, failure_threshold,
			recovery_cooldown_seconds, half_open_max_probes, auto_failover_enabled,
			max_failover_lag_seconds, auto_rebalance_enabled, rebalance_threshold_pct,
			rebalance_cooldown_seconds, rebalance_max_concurrent, last_rebalance_at, updated_at
		) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE last_rebalance_at = VALUES(last_rebalance_at), updated_at = VALUES(updated_at)`,
		def.ProbeIntervalSeconds, def.ProbeTimeoutMS, def.FailureThreshold,
		def.RecoveryCooldownSeconds, def.HalfOpenMaxProbes, boolToInt(def.AutoFailoverEnabled),
		def.MaxFailoverLagSeconds, boolToInt(def.AutoRebalanceEnabled), def.RebalanceThresholdPct,
		def.RebalanceCooldownSeconds, def.RebalanceMaxConcurrent, ts, ts,
	)
	if err != nil || res == nil {
		return fmt.Errorf("directory: record last rebalance: err=%v res=%v", err, res)
	}
	return nil
}

// ClusterNodeHealth persists the latest active health & circuit-breaker state for a pod.
type ClusterNodeHealth struct {
	NodeID              int    `json:"node_id"`
	State               string `json:"state"`
	ConsecutiveFailures int    `json:"consecutive_failures"`
	LastProbeAt         int64  `json:"last_probe_at"`
	LastOKAt            int64  `json:"last_ok_at"`
	LastLatencyMS       int    `json:"last_latency_ms"`
	OpenedUntil         int64  `json:"opened_until"`
	LastError           string `json:"last_error"`
	ReportedBy          int    `json:"reported_by"`
	UpdatedAt           int64  `json:"updated_at"`
}

// UpsertClusterNodeHealth stores one node's health snapshot into MariaDB.
func (d *SQLDirectory) UpsertClusterNodeHealth(h ClusterNodeHealth) error {
	if h.NodeID < 0 || h.NodeID > 255 {
		return fmt.Errorf("directory: invalid cluster health node_id %d", h.NodeID)
	}
	state := strings.ToLower(strings.TrimSpace(h.State))
	if state == "" {
		state = "healthy"
	}
	errMsg := h.LastError
	if len(errMsg) > 512 {
		errMsg = errMsg[:512]
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`INSERT INTO cluster_node_health (
			node_id, state, consecutive_failures, last_probe_at, last_ok_at,
			last_latency_ms, opened_until, last_error, reported_by, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			state = VALUES(state),
			consecutive_failures = VALUES(consecutive_failures),
			last_probe_at = VALUES(last_probe_at),
			last_ok_at = VALUES(last_ok_at),
			last_latency_ms = VALUES(last_latency_ms),
			opened_until = VALUES(opened_until),
			last_error = VALUES(last_error),
			reported_by = VALUES(reported_by),
			updated_at = VALUES(updated_at)`,
		h.NodeID, state, h.ConsecutiveFailures, h.LastProbeAt, h.LastOKAt,
		h.LastLatencyMS, h.OpenedUntil, errMsg, h.ReportedBy, now,
	)
	if err != nil || res == nil {
		return fmt.Errorf("directory: upsert cluster health node %d: err=%v res=%v", h.NodeID, err, res)
	}
	return nil
}

// ListClusterNodeHealth returns all stored node health rows ordered by node_id.
func (d *SQLDirectory) ListClusterNodeHealth() (out []ClusterNodeHealth, err error) {
	rows, err := d.db.Query(
		`SELECT node_id, state, consecutive_failures, last_probe_at, last_ok_at,
		        last_latency_ms, opened_until, last_error, reported_by, updated_at
		   FROM cluster_node_health ORDER BY node_id`,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var h ClusterNodeHealth
		if sErr := rows.Scan(
			&h.NodeID, &h.State, &h.ConsecutiveFailures, &h.LastProbeAt, &h.LastOKAt,
			&h.LastLatencyMS, &h.OpenedUntil, &h.LastError, &h.ReportedBy, &h.UpdatedAt,
		); sErr != nil {
			return nil, sErr
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// NodeMailboxUser describes one active/shared mailbox placement for rebalancing.
type NodeMailboxUser struct {
	Username   string `json:"username"`
	Homeserver int    `json:"homeserver"`
	Maildir    string `json:"maildir"`
}

// ListNodeMailboxAssignments returns provisioned active and shared mailboxes
// sorted deterministically by homeserver and lowercase username.
func (d *SQLDirectory) ListNodeMailboxAssignments() (out []NodeMailboxUser, err error) {
	rows, err := d.db.Query(
		`SELECT LOWER(username), homeserver, maildir
		   FROM users
		  WHERE maildir <> '' AND address_status IN (0, 4)
		  ORDER BY homeserver ASC, LOWER(username) ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var item NodeMailboxUser
		if sErr := rows.Scan(&item.Username, &item.Homeserver, &item.Maildir); sErr != nil {
			return nil, sErr
		}
		out = append(out, item)
	}
	return out, rows.Err()
}
