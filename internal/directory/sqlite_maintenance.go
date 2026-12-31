package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Defaults and bounds for scheduled objectstore SQLite integrity and WAL maintenance.
const (
	DefSQLiteMaintIntervalMin = 360
	MinSQLiteMaintIntervalMin = 15
	MaxSQLiteMaintIntervalMin = 10080

	DefSQLiteMaintRetentionDays = 30
	MinSQLiteMaintRetentionDays = 1
	MaxSQLiteMaintRetentionDays = 365

	SQLiteMaintWALOff      = "off"
	SQLiteMaintWALPassive  = "passive"
	SQLiteMaintWALTruncate = "truncate"

	SQLiteMaintTriggerScheduled = "scheduled"
	SQLiteMaintTriggerManual    = "manual"

	SQLiteMaintStatusOK       = "ok"
	SQLiteMaintStatusFindings = "findings"
	SQLiteMaintStatusError    = "error"

	defaultSQLiteMaintRunLimit = 50
	maxSQLiteMaintRunLimit     = 500
)

// ErrInvalidSQLiteMaintenanceSettings reports invalid SQLite maintenance configuration values.
var ErrInvalidSQLiteMaintenanceSettings = errors.New("directory: invalid sqlite maintenance settings")

// SQLiteMaintenanceSettings controls periodic objectstore integrity_check and WAL checkpointing.
type SQLiteMaintenanceSettings struct {
	Enabled           bool   `json:"enabled"`
	IntervalMinutes   int    `json:"interval_minutes"`
	WALCheckpointMode string `json:"wal_checkpoint_mode"`
	AutoRepair        bool   `json:"auto_repair"`
	AutoRebuildFTS    bool   `json:"auto_rebuild_fts"`
	FTSOptimize       bool   `json:"fts_optimize"`
	CheckContentFiles bool   `json:"check_content_files"`
	RetentionDays     int    `json:"retention_days"`
	UpdatedAt         int64  `json:"updated_at"`
}

// SQLiteMaintenanceRun records one pod's execution summary and findings payload.
type SQLiteMaintenanceRun struct {
	ID                  int64  `json:"id"`
	NodeID              int    `json:"node_id"`
	TriggerKind         string `json:"trigger_kind"`
	Status              string `json:"status"`
	TargetEmail         string `json:"target_email"`
	MailboxesChecked    int    `json:"mailboxes_checked"`
	MailboxesHealthy    int    `json:"mailboxes_healthy"`
	MailboxesWithIssues int    `json:"mailboxes_with_issues"`
	MailboxesBusy       int    `json:"mailboxes_busy"`
	MailboxesRepaired   int    `json:"mailboxes_repaired"`
	FTSChecked          int    `json:"fts_checked"`
	FTSCorrupt          int    `json:"fts_corrupt"`
	FTSRebuilt          int    `json:"fts_rebuilt"`
	WALCheckpoints      int    `json:"wal_checkpoints"`
	WALBytesBefore      int64  `json:"wal_bytes_before"`
	WALBytesAfter       int64  `json:"wal_bytes_after"`
	FindingsJSON        string `json:"findings_json"`
	ErrorMessage        string `json:"error_message"`
	Actor               string `json:"actor"`
	StartedAt           int64  `json:"started_at"`
	FinishedAt          int64  `json:"finished_at"`
}

// SQLiteMaintenanceRunFilter narrows ListSQLiteMaintenanceRuns queries.
type SQLiteMaintenanceRunFilter struct {
	NodeID *int
	Status string
	Limit  int
}

// DefaultSQLiteMaintenanceSettings returns safe online read-only defaults.
func DefaultSQLiteMaintenanceSettings() SQLiteMaintenanceSettings {
	return SQLiteMaintenanceSettings{
		Enabled:           false,
		IntervalMinutes:   DefSQLiteMaintIntervalMin,
		WALCheckpointMode: SQLiteMaintWALPassive,
		AutoRepair:        false,
		AutoRebuildFTS:    false,
		FTSOptimize:       false,
		CheckContentFiles: true,
		RetentionDays:     DefSQLiteMaintRetentionDays,
	}
}

// ValidSQLiteWALMode reports whether mode is one of off, passive, or truncate.
func ValidSQLiteWALMode(mode string) bool {
	return mode == SQLiteMaintWALOff || mode == SQLiteMaintWALPassive || mode == SQLiteMaintWALTruncate
}

// NormalizeAndValidateSQLiteMaintenanceSettings normalizes enum strings and validates bounds.
func NormalizeAndValidateSQLiteMaintenanceSettings(s SQLiteMaintenanceSettings) (SQLiteMaintenanceSettings, error) {
	s.WALCheckpointMode = strings.ToLower(strings.TrimSpace(s.WALCheckpointMode))
	if s.WALCheckpointMode == "" {
		s.WALCheckpointMode = SQLiteMaintWALPassive
	}
	if !ValidSQLiteWALMode(s.WALCheckpointMode) {
		return SQLiteMaintenanceSettings{}, fmt.Errorf("%w: wal_checkpoint_mode must be off, passive, or truncate", ErrInvalidSQLiteMaintenanceSettings)
	}
	if s.IntervalMinutes == 0 {
		s.IntervalMinutes = DefSQLiteMaintIntervalMin
	}
	if s.IntervalMinutes < MinSQLiteMaintIntervalMin || s.IntervalMinutes > MaxSQLiteMaintIntervalMin {
		return SQLiteMaintenanceSettings{}, fmt.Errorf("%w: interval_minutes must be between %d and %d", ErrInvalidSQLiteMaintenanceSettings, MinSQLiteMaintIntervalMin, MaxSQLiteMaintIntervalMin)
	}
	if s.RetentionDays == 0 {
		s.RetentionDays = DefSQLiteMaintRetentionDays
	}
	if s.RetentionDays < MinSQLiteMaintRetentionDays || s.RetentionDays > MaxSQLiteMaintRetentionDays {
		return SQLiteMaintenanceSettings{}, fmt.Errorf("%w: retention_days must be between %d and %d", ErrInvalidSQLiteMaintenanceSettings, MinSQLiteMaintRetentionDays, MaxSQLiteMaintRetentionDays)
	}
	return s, nil
}

// GetSQLiteMaintenanceSettings loads singleton maintenance settings or safe defaults when absent.
func (d *SQLDirectory) GetSQLiteMaintenanceSettings() (SQLiteMaintenanceSettings, bool, error) {
	var s SQLiteMaintenanceSettings
	var enabled, autoRepair, autoRebuildFTS, ftsOpt, checkContent int
	err := d.db.QueryRow(
		`SELECT enabled, interval_minutes, wal_checkpoint_mode, auto_repair,
		        auto_rebuild_fts, fts_optimize, check_content_files, retention_days, updated_at
		   FROM sqlite_maintenance_settings WHERE id = 1`,
	).Scan(&enabled, &s.IntervalMinutes, &s.WALCheckpointMode, &autoRepair,
		&autoRebuildFTS, &ftsOpt, &checkContent, &s.RetentionDays, &s.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultSQLiteMaintenanceSettings(), false, nil
	}
	if err != nil {
		return SQLiteMaintenanceSettings{}, false, err
	}
	s.Enabled = enabled != 0
	s.AutoRepair = autoRepair != 0
	s.AutoRebuildFTS = autoRebuildFTS != 0
	s.FTSOptimize = ftsOpt != 0
	s.CheckContentFiles = checkContent != 0
	return s, true, nil
}

// SetSQLiteMaintenanceSettings validates and persists singleton maintenance settings.
func (d *SQLDirectory) SetSQLiteMaintenanceSettings(s SQLiteMaintenanceSettings) error {
	norm, err := NormalizeAndValidateSQLiteMaintenanceSettings(s)
	if err != nil {
		return err
	}
	now := time.Now().UnixMilli()
	_, err = d.db.Exec(
		`INSERT INTO sqlite_maintenance_settings
		   (id, enabled, interval_minutes, wal_checkpoint_mode, auto_repair,
		    auto_rebuild_fts, fts_optimize, check_content_files, retention_days, updated_at)
		 VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   enabled=VALUES(enabled),
		   interval_minutes=VALUES(interval_minutes),
		   wal_checkpoint_mode=VALUES(wal_checkpoint_mode),
		   auto_repair=VALUES(auto_repair),
		   auto_rebuild_fts=VALUES(auto_rebuild_fts),
		   fts_optimize=VALUES(fts_optimize),
		   check_content_files=VALUES(check_content_files),
		   retention_days=VALUES(retention_days),
		   updated_at=VALUES(updated_at)`,
		boolInt(norm.Enabled), norm.IntervalMinutes, norm.WALCheckpointMode,
		boolInt(norm.AutoRepair), boolInt(norm.AutoRebuildFTS), boolInt(norm.FTSOptimize),
		boolInt(norm.CheckContentFiles), norm.RetentionDays, now,
	)
	return err
}

// CreateSQLiteMaintenanceRun stores a completed maintenance run row and returns its ID.
func (d *SQLDirectory) CreateSQLiteMaintenanceRun(r SQLiteMaintenanceRun) (int64, error) {
	trigger := strings.ToLower(strings.TrimSpace(r.TriggerKind))
	if trigger != SQLiteMaintTriggerScheduled && trigger != SQLiteMaintTriggerManual {
		return 0, fmt.Errorf("%w: invalid trigger_kind %q", ErrInvalidSQLiteMaintenanceSettings, r.TriggerKind)
	}
	status := strings.ToLower(strings.TrimSpace(r.Status))
	if status != SQLiteMaintStatusOK && status != SQLiteMaintStatusFindings && status != SQLiteMaintStatusError {
		return 0, fmt.Errorf("%w: invalid status %q", ErrInvalidSQLiteMaintenanceSettings, r.Status)
	}
	findings := strings.TrimSpace(r.FindingsJSON)
	if findings == "" {
		findings = "[]"
	}
	errMsg := truncateSQLiteMaintText(r.ErrorMessage, 1024)
	actor := truncateSQLiteMaintText(r.Actor, 320)
	target := truncateSQLiteMaintText(strings.ToLower(strings.TrimSpace(r.TargetEmail)), 320)
	res, err := d.db.Exec(
		`INSERT INTO sqlite_maintenance_runs
		   (node_id, trigger_kind, status, target_email, mailboxes_checked, mailboxes_healthy,
		    mailboxes_with_issues, mailboxes_busy, mailboxes_repaired, fts_checked, fts_corrupt,
		    fts_rebuilt, wal_checkpoints, wal_bytes_before, wal_bytes_after, findings_json,
		    error_message, actor, started_at, finished_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.NodeID, trigger, status, target, r.MailboxesChecked, r.MailboxesHealthy,
		r.MailboxesWithIssues, r.MailboxesBusy, r.MailboxesRepaired, r.FTSChecked, r.FTSCorrupt,
		r.FTSRebuilt, r.WALCheckpoints, r.WALBytesBefore, r.WALBytesAfter, findings,
		errMsg, actor, r.StartedAt, r.FinishedAt,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetSQLiteMaintenanceRun returns one maintenance run by ID.
func (d *SQLDirectory) GetSQLiteMaintenanceRun(id int64) (SQLiteMaintenanceRun, bool, error) {
	row := d.db.QueryRow(
		`SELECT id, node_id, trigger_kind, status, target_email, mailboxes_checked, mailboxes_healthy,
		        mailboxes_with_issues, mailboxes_busy, mailboxes_repaired, fts_checked, fts_corrupt,
		        fts_rebuilt, wal_checkpoints, wal_bytes_before, wal_bytes_after, findings_json,
		        error_message, actor, started_at, finished_at
		   FROM sqlite_maintenance_runs WHERE id = ?`, id)
	r, err := scanSQLiteMaintenanceRun(row)
	if errors.Is(err, sql.ErrNoRows) {
		return SQLiteMaintenanceRun{}, false, nil
	}
	if err != nil {
		return SQLiteMaintenanceRun{}, false, err
	}
	return r, true, nil
}

// ListSQLiteMaintenanceRuns lists recent maintenance runs, returning a non-nil empty slice when none match.
func (d *SQLDirectory) ListSQLiteMaintenanceRuns(flt SQLiteMaintenanceRunFilter) (out []SQLiteMaintenanceRun, err error) {
	query, args := buildSQLiteMaintRunQuery(flt)
	rows, err := d.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = []SQLiteMaintenanceRun{}
	for rows.Next() {
		r, sErr := scanSQLiteMaintenanceRun(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// DeleteSQLiteMaintenanceRun removes one maintenance run row by ID.
func (d *SQLDirectory) DeleteSQLiteMaintenanceRun(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM sqlite_maintenance_runs WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// PruneSQLiteMaintenanceRuns removes run history rows older than cutoffMs.
func (d *SQLDirectory) PruneSQLiteMaintenanceRuns(cutoffMs int64) (int64, error) {
	res, err := d.db.Exec(`DELETE FROM sqlite_maintenance_runs WHERE finished_at < ?`, cutoffMs)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func buildSQLiteMaintRunQuery(flt SQLiteMaintenanceRunFilter) (string, []any) {
	where := []string{}
	args := []any{}
	if flt.NodeID != nil {
		where = append(where, "node_id = ?")
		args = append(args, *flt.NodeID)
	}
	if st := strings.ToLower(strings.TrimSpace(flt.Status)); st != "" {
		where = append(where, "status = ?")
		args = append(args, st)
	}
	limit := flt.Limit
	if limit <= 0 {
		limit = defaultSQLiteMaintRunLimit
	}
	if limit > maxSQLiteMaintRunLimit {
		limit = maxSQLiteMaintRunLimit
	}
	query := `SELECT id, node_id, trigger_kind, status, target_email, mailboxes_checked, mailboxes_healthy,
		        mailboxes_with_issues, mailboxes_busy, mailboxes_repaired, fts_checked, fts_corrupt,
		        fts_rebuilt, wal_checkpoints, wal_bytes_before, wal_bytes_after, findings_json,
		        error_message, actor, started_at, finished_at
		   FROM sqlite_maintenance_runs`
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += " ORDER BY finished_at DESC, id DESC LIMIT ?"
	args = append(args, limit)
	return query, args
}

func scanSQLiteMaintenanceRun(sc interface{ Scan(...any) error }) (SQLiteMaintenanceRun, error) {
	var r SQLiteMaintenanceRun
	err := sc.Scan(
		&r.ID, &r.NodeID, &r.TriggerKind, &r.Status, &r.TargetEmail,
		&r.MailboxesChecked, &r.MailboxesHealthy, &r.MailboxesWithIssues,
		&r.MailboxesBusy, &r.MailboxesRepaired, &r.FTSChecked, &r.FTSCorrupt,
		&r.FTSRebuilt, &r.WALCheckpoints, &r.WALBytesBefore, &r.WALBytesAfter,
		&r.FindingsJSON, &r.ErrorMessage, &r.Actor, &r.StartedAt, &r.FinishedAt,
	)
	return r, err
}

func truncateSQLiteMaintText(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}
