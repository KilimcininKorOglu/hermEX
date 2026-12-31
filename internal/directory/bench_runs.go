package directory

import (
	"database/sql"
	"errors"
	"strings"
)

const (
	defaultBenchRunListLimit = 50
	maxBenchRunListLimit     = 200
)

// BenchRun is a persisted summary and sanitized report from a hermex-bench run.
type BenchRun struct {
	ID            int64  `json:"id"`
	RunID         string `json:"run_id"`
	Profile       string `json:"profile"`
	TargetSummary string `json:"target_summary"`
	ProtocolsJSON string `json:"protocols_json"`
	Workers       int    `json:"workers"`
	DurationMS    int64  `json:"duration_ms"`
	AllowWrite    bool   `json:"allow_write"`
	Status        string `json:"status"`
	Verdict       string `json:"verdict"`
	NodeID        int    `json:"node_id"`
	CreatedBy     string `json:"created_by"`
	StartedAt     int64  `json:"started_at"`
	FinishedAt    int64  `json:"finished_at"`
	ReportJSON    string `json:"report_json"`
}

// CreateBenchRun inserts a sanitized benchmark report row and returns its ID.
func (d *SQLDirectory) CreateBenchRun(r BenchRun) (int64, error) {
	protocols := strings.TrimSpace(r.ProtocolsJSON)
	if protocols == "" {
		protocols = "[]"
	}
	report := strings.TrimSpace(r.ReportJSON)
	if report == "" {
		report = "{}"
	}
	res, err := d.db.Exec(
		`INSERT INTO bench_runs
		 (run_id, profile, target_summary, protocols_json, workers, duration_ms, allow_write,
		  status, verdict, node_id, created_by, started_at, finished_at, report_json)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		clipEpochField(r.RunID, 64, "bench"),
		clipEpochField(r.Profile, 32, "custom"),
		clipEpochField(r.TargetSummary, 255, ""),
		protocols,
		r.Workers,
		r.DurationMS,
		boolInt(r.AllowWrite),
		clipEpochField(r.Status, 24, "completed"),
		clipEpochField(r.Verdict, 24, ""),
		r.NodeID,
		clipEpochField(r.CreatedBy, 255, "system"),
		r.StartedAt,
		r.FinishedAt,
		report,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetBenchRun loads one persisted benchmark run by numeric ID.
func (d *SQLDirectory) GetBenchRun(id int64) (BenchRun, bool, error) {
	var r BenchRun
	var allowWrite int
	err := d.readQueryRowScan(
		`SELECT id, run_id, profile, target_summary, protocols_json, workers, duration_ms,
		        allow_write, status, verdict, node_id, created_by, started_at, finished_at, report_json
		 FROM bench_runs WHERE id = ?`,
		[]any{id},
		func(row *sql.Row) error {
			return row.Scan(
				&r.ID, &r.RunID, &r.Profile, &r.TargetSummary, &r.ProtocolsJSON, &r.Workers, &r.DurationMS,
				&allowWrite, &r.Status, &r.Verdict, &r.NodeID, &r.CreatedBy, &r.StartedAt, &r.FinishedAt, &r.ReportJSON,
			)
		},
	)
	if errors.Is(err, sql.ErrNoRows) {
		return BenchRun{}, false, nil
	}
	if err != nil {
		return BenchRun{}, false, err
	}
	r.AllowWrite = allowWrite != 0
	return r, true, nil
}

// ListBenchRuns returns recent benchmark runs ordered newest-first. Empty lists
// are always non-nil so JSON output encodes as [].
func (d *SQLDirectory) ListBenchRuns(limit int) (out []BenchRun, err error) {
	if limit <= 0 {
		limit = defaultBenchRunListLimit
	}
	if limit > maxBenchRunListLimit {
		limit = maxBenchRunListLimit
	}
	rows, err := d.readQuery(
		`SELECT id, run_id, profile, target_summary, protocols_json, workers, duration_ms,
		        allow_write, status, verdict, node_id, created_by, started_at, finished_at, report_json
		 FROM bench_runs ORDER BY started_at DESC, id DESC LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := rows.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	out = make([]BenchRun, 0)
	for rows.Next() {
		var r BenchRun
		var allowWrite int
		if sErr := rows.Scan(
			&r.ID, &r.RunID, &r.Profile, &r.TargetSummary, &r.ProtocolsJSON, &r.Workers, &r.DurationMS,
			&allowWrite, &r.Status, &r.Verdict, &r.NodeID, &r.CreatedBy, &r.StartedAt, &r.FinishedAt, &r.ReportJSON,
		); sErr != nil {
			return nil, sErr
		}
		r.AllowWrite = allowWrite != 0
		out = append(out, r)
	}
	if rErr := rows.Err(); rErr != nil {
		return nil, rErr
	}
	return out, nil
}

// DeleteBenchRun removes one benchmark run row by ID.
func (d *SQLDirectory) DeleteBenchRun(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM bench_runs WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}
