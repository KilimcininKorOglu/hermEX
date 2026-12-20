package directory

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

// Declarative config action, trigger, and status constants.
const (
	DeclActionPlan  = "plan"
	DeclActionApply = "apply"
	DeclActionDrift = "drift"

	DeclStatusInSync  = "in_sync"
	DeclStatusDrift   = "drift"
	DeclStatusApplied = "applied"
	DeclStatusError   = "error"
)

// DeclarativeConfigBaseline holds the singleton GitOps desired-state manifest stored in MariaDB.
type DeclarativeConfigBaseline struct {
	Format         string `json:"format"`
	ContentText    string `json:"content_text"`
	SHA256         string `json:"sha256"`
	PruneDefault   bool   `json:"prune_default"`
	LastDriftCount int    `json:"last_drift_count"`
	LastCheckedAt  int64  `json:"last_checked_at"`
	UpdatedBy      string `json:"updated_by"`
	UpdatedAt      int64  `json:"updated_at"`
}

// DeclarativeConfigRun records one plan, apply, or scheduled drift check run.
type DeclarativeConfigRun struct {
	ID             int64  `json:"id"`
	Action         string `json:"action"`
	TriggerType    string `json:"trigger_type"`
	Actor          string `json:"actor"`
	Format         string `json:"format"`
	ManifestSHA256 string `json:"manifest_sha256"`
	Prune          bool   `json:"prune"`
	DryRun         bool   `json:"dry_run"`
	Creates        int    `json:"creates"`
	Updates        int    `json:"updates"`
	Deletes        int    `json:"deletes"`
	Unmanaged      int    `json:"unmanaged"`
	Errors         int    `json:"errors"`
	Status         string `json:"status"`
	Summary        string `json:"summary"`
	DiffJSON       string `json:"diff_json,omitempty"`
	StartedAt      int64  `json:"started_at"`
	FinishedAt     int64  `json:"finished_at"`
}

// DeclarativeConfigStats aggregates baseline state for dashboards and metrics.
type DeclarativeConfigStats struct {
	HasBaseline    bool  `json:"has_baseline"`
	LastDriftCount int   `json:"last_drift_count"`
	LastCheckedAt  int64 `json:"last_checked_at"`
	TotalRuns      int   `json:"total_runs"`
}

func validateDeclarativeBaseline(b DeclarativeConfigBaseline) (DeclarativeConfigBaseline, error) {
	b.Format = strings.ToLower(strings.TrimSpace(b.Format))
	if b.Format != "yaml" && b.Format != "json" {
		return DeclarativeConfigBaseline{}, errors.New("directory: declarative config format must be yaml or json")
	}
	if strings.TrimSpace(b.ContentText) == "" {
		return DeclarativeConfigBaseline{}, errors.New("directory: declarative config content cannot be empty")
	}
	b.SHA256 = truncateRunes(strings.TrimSpace(b.SHA256), 64)
	b.UpdatedBy = truncateRunes(strings.TrimSpace(b.UpdatedBy), 191)
	return b, nil
}

// GetDeclarativeBaseline returns the stored singleton baseline, or found=false when absent.
func (d *SQLDirectory) GetDeclarativeBaseline() (DeclarativeConfigBaseline, bool, error) {
	var b DeclarativeConfigBaseline
	var pruneInt int
	err := d.db.QueryRow(`SELECT format, content_text, sha256, prune_default, last_drift_count, last_checked_at, updated_by, updated_at
		FROM declarative_config_baselines WHERE id = 1`).Scan(
		&b.Format, &b.ContentText, &b.SHA256, &pruneInt,
		&b.LastDriftCount, &b.LastCheckedAt, &b.UpdatedBy, &b.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return DeclarativeConfigBaseline{}, false, nil
	}
	if err != nil {
		return DeclarativeConfigBaseline{}, false, err
	}
	b.PruneDefault = pruneInt != 0
	return b, true, nil
}

// SetDeclarativeBaseline validates and upserts the singleton baseline manifest.
func (d *SQLDirectory) SetDeclarativeBaseline(b DeclarativeConfigBaseline) error {
	clean, err := validateDeclarativeBaseline(b)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Unix()
	return execDBNoResult(d.db, `INSERT INTO declarative_config_baselines (
		id, format, content_text, sha256, prune_default, last_drift_count, last_checked_at, updated_by, updated_at
	) VALUES (1, ?, ?, ?, ?, 0, 0, ?, ?)
	ON DUPLICATE KEY UPDATE
		format = VALUES(format), content_text = VALUES(content_text), sha256 = VALUES(sha256),
		prune_default = VALUES(prune_default), updated_by = VALUES(updated_by), updated_at = VALUES(updated_at)`,
		clean.Format, clean.ContentText, clean.SHA256, boolToInt(clean.PruneDefault), clean.UpdatedBy, now,
	)
}

// DeleteDeclarativeBaseline removes the stored singleton baseline manifest.
func (d *SQLDirectory) DeleteDeclarativeBaseline() (bool, error) {
	res, err := d.db.Exec(`DELETE FROM declarative_config_baselines WHERE id = 1`)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// UpdateDeclarativeBaselineDrift records the latest drift check count and timestamp.
func (d *SQLDirectory) UpdateDeclarativeBaselineDrift(driftCount int, checkedAt int64) error {
	return execDBNoResult(d.db, `UPDATE declarative_config_baselines SET last_drift_count = ?, last_checked_at = ? WHERE id = 1`,
		driftCount, checkedAt)
}

const declRunCols = `id, action, trigger_type, actor, format, manifest_sha256, prune, dry_run, creates, updates, deletes, unmanaged, errors, status, summary, started_at, finished_at`

func scanDeclarativeRun(scan func(dest ...any) error) (DeclarativeConfigRun, error) {
	var r DeclarativeConfigRun
	var pruneInt, dryInt int
	err := scan(
		&r.ID, &r.Action, &r.TriggerType, &r.Actor, &r.Format, &r.ManifestSHA256,
		&pruneInt, &dryInt, &r.Creates, &r.Updates, &r.Deletes, &r.Unmanaged,
		&r.Errors, &r.Status, &r.Summary, &r.StartedAt, &r.FinishedAt,
	)
	if err != nil {
		return DeclarativeConfigRun{}, err
	}
	r.Prune = pruneInt != 0
	r.DryRun = dryInt != 0
	return r, nil
}

// InsertDeclarativeConfigRun persists one plan/apply/drift run entry.
func (d *SQLDirectory) InsertDeclarativeConfigRun(run DeclarativeConfigRun) (int64, error) {
	diffJSON := strings.TrimSpace(run.DiffJSON)
	if diffJSON == "" {
		diffJSON = "[]"
	}
	res, err := d.db.Exec(`INSERT INTO declarative_config_runs (
		action, trigger_type, actor, format, manifest_sha256, prune, dry_run,
		creates, updates, deletes, unmanaged, errors, status, summary, diff_json, started_at, finished_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		truncateRunes(strings.TrimSpace(run.Action), 16),
		truncateRunes(strings.TrimSpace(run.TriggerType), 16),
		truncateRunes(strings.TrimSpace(run.Actor), 191),
		truncateRunes(strings.TrimSpace(run.Format), 16),
		truncateRunes(strings.TrimSpace(run.ManifestSHA256), 64),
		boolToInt(run.Prune), boolToInt(run.DryRun),
		run.Creates, run.Updates, run.Deletes, run.Unmanaged, run.Errors,
		truncateRunes(strings.TrimSpace(run.Status), 16),
		truncateRunes(strings.TrimSpace(run.Summary), 512),
		diffJSON, run.StartedAt, run.FinishedAt,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListDeclarativeConfigRuns returns recent run summaries ordered newest first.
func (d *SQLDirectory) ListDeclarativeConfigRuns(limit int) (out []DeclarativeConfigRun, err error) {
	if limit <= 0 || limit > 200 {
		limit = 30
	}
	rows, err := d.db.Query(`SELECT `+declRunCols+` FROM declarative_config_runs ORDER BY started_at DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		r, sErr := scanDeclarativeRun(rows.Scan)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetDeclarativeConfigRun returns one run record by ID including diff JSON.
func (d *SQLDirectory) GetDeclarativeConfigRun(id int64) (DeclarativeConfigRun, bool, error) {
	var r DeclarativeConfigRun
	var pruneInt, dryInt int
	err := d.db.QueryRow(`SELECT `+declRunCols+`, diff_json FROM declarative_config_runs WHERE id = ?`, id).Scan(
		&r.ID, &r.Action, &r.TriggerType, &r.Actor, &r.Format, &r.ManifestSHA256,
		&pruneInt, &dryInt, &r.Creates, &r.Updates, &r.Deletes, &r.Unmanaged,
		&r.Errors, &r.Status, &r.Summary, &r.StartedAt, &r.FinishedAt, &r.DiffJSON,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return DeclarativeConfigRun{}, false, nil
	}
	if err != nil {
		return DeclarativeConfigRun{}, false, err
	}
	r.Prune = pruneInt != 0
	r.DryRun = dryInt != 0
	return r, true, nil
}

// PruneDeclarativeConfigRuns deletes run rows started earlier than beforeUnix.
func (d *SQLDirectory) PruneDeclarativeConfigRuns(beforeUnix int64) (int64, error) {
	res, err := d.db.Exec(`DELETE FROM declarative_config_runs WHERE started_at < ?`, beforeUnix)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// GetDeclarativeConfigStats summarizes baseline presence, last drift count, and run count.
func (d *SQLDirectory) GetDeclarativeConfigStats() (DeclarativeConfigStats, error) {
	var st DeclarativeConfigStats
	err := d.db.QueryRow(`SELECT last_drift_count, last_checked_at FROM declarative_config_baselines WHERE id = 1`).
		Scan(&st.LastDriftCount, &st.LastCheckedAt)
	if err == nil {
		st.HasBaseline = true
	} else if !errors.Is(err, sql.ErrNoRows) {
		return DeclarativeConfigStats{}, err
	}
	err = d.db.QueryRow(`SELECT COUNT(*) FROM declarative_config_runs`).Scan(&st.TotalRuns)
	return st, err
}
