package logging

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

const logPruneBatch = 5000

// LogEntry is one stored log event, projected for the admin log viewer.
type LogEntry struct {
	Time       time.Time `json:"ts"`
	Level      string    `json:"level"`
	Subsystem  string    `json:"subsystem"`
	Name       string    `json:"event"`
	User       string    `json:"user"`
	RemoteAddr string    `json:"remote_addr"`
	Err        string    `json:"err"`
}

// Reader queries the centralized MariaDB system_logs table for the admin viewer.
type Reader struct {
	db *sql.DB
}

// NewReader configures a lazy pooled MariaDB reader for system_logs.
func NewReader(dsn string) (*Reader, error) {
	db, err := openLogDB(dsn)
	if err != nil {
		return nil, err
	}
	return &Reader{db: db}, nil
}

// Recent returns the newest log events, most recent first, up to limit, optionally
// filtered to a single subsystem (empty matches all subsystems).
func (r *Reader) Recent(ctx context.Context, subsystem string, limit int64) ([]LogEntry, error) {
	if err := ensureLogTable(ctx, r.db); err != nil {
		return nil, err
	}
	if subsystem != "" {
		return r.query(ctx,
			`SELECT occurred_at_ns, level, subsystem, event, user, remote_addr, err
			 FROM system_logs WHERE subsystem = ? ORDER BY occurred_at_ns DESC, id DESC LIMIT ?`,
			subsystem, clampLogLimit(limit),
		)
	}
	return r.query(ctx,
		`SELECT occurred_at_ns, level, subsystem, event, user, remote_addr, err
		 FROM system_logs ORDER BY occurred_at_ns DESC, id DESC LIMIT ?`,
		clampLogLimit(limit),
	)
}

// RecentByEvent returns the newest events carrying one event name, most recent first.
func (r *Reader) RecentByEvent(ctx context.Context, event string, limit int64) ([]LogEntry, error) {
	if err := ensureLogTable(ctx, r.db); err != nil {
		return nil, err
	}
	return r.query(ctx,
		`SELECT occurred_at_ns, level, subsystem, event, user, remote_addr, err
		 FROM system_logs WHERE event = ? ORDER BY occurred_at_ns DESC, id DESC LIMIT ?`,
		event, clampLogLimit(limit),
	)
}

func clampLogLimit(limit int64) int64 {
	if limit <= 0 {
		return 50
	}
	if limit > 5000 {
		return 5000
	}
	return limit
}

func (r *Reader) query(ctx context.Context, stmt string, args ...any) ([]LogEntry, error) {
	rows, err := r.db.QueryContext(ctx, stmt, args...)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cErr := rows.Close(); cErr != nil && err == nil {
			err = cErr
		}
	}()
	var entries []LogEntry
	for rows.Next() {
		var ns int64
		var e LogEntry
		if sErr := rows.Scan(&ns, &e.Level, &e.Subsystem, &e.Name, &e.User, &e.RemoteAddr, &e.Err); sErr != nil {
			return nil, sErr
		}
		e.Time = time.Unix(0, ns).UTC()
		entries = append(entries, e)
	}
	if rErr := rows.Err(); rErr != nil {
		return nil, rErr
	}
	return entries, nil
}

// PruneOlderThan deletes stored log events older than cutoff in bounded batches
// to avoid long InnoDB lock holds under high log volume.
func (r *Reader) PruneOlderThan(ctx context.Context, cutoff time.Time) (int64, error) {
	if err := ensureLogTable(ctx, r.db); err != nil {
		return 0, err
	}
	cutoffNs := cutoff.UTC().UnixNano()
	var total int64
	for {
		res, err := r.db.ExecContext(ctx,
			`DELETE FROM system_logs WHERE occurred_at_ns < ? LIMIT ?`,
			cutoffNs, logPruneBatch,
		)
		if err != nil {
			return total, err
		}
		if res == nil {
			return total, errors.New("logging: unexpected nil ExecContext result during prune")
		}
		n, aErr := res.RowsAffected()
		if aErr != nil {
			return total, aErr
		}
		total += n
		if n < logPruneBatch {
			return total, nil
		}
	}
}

// Close closes the underlying MariaDB reader pool.
func (r *Reader) Close() error {
	if r == nil || r.db == nil {
		return nil
	}
	return r.db.Close()
}
