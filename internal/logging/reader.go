package logging

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	logPruneBatch       = 5000
	logReplicaPingLimit = 3 * time.Second
)

// LogEntry is one stored log event, projected for the admin viewer.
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
	db               *sql.DB
	replicaMu        sync.RWMutex
	replicaDB        *sql.DB
	replicaDSN       string
	replicaErr       string
	replicaQueries   atomic.Uint64
	replicaFallbacks atomic.Uint64
}

// NewReader configures a lazy pooled MariaDB reader for system_logs.
func NewReader(dsn string) (*Reader, error) {
	db, err := openLogDB(dsn)
	if err != nil {
		return nil, err
	}
	return &Reader{db: db}, nil
}

// SetReadReplica atomically swaps the read-replica pool used for system_logs reads.
// An empty dsn clears the replica and routes reads back to the primary pool.
// On open or ping failure the previous pool stays active and an error is returned.
func (r *Reader) SetReadReplica(dsn string) error {
	if r == nil {
		return nil
	}
	trimmed := strings.TrimSpace(dsn)
	if trimmed == "" {
		r.swapReplica(nil, "", "")
		return nil
	}
	cand, err := openLogDB(trimmed)
	if err != nil {
		r.setReplicaErr(err.Error())
		return err
	}
	pCtx, cancel := context.WithTimeout(context.Background(), logReplicaPingLimit)
	defer cancel()
	if err := cand.PingContext(pCtx); err != nil {
		if cErr := cand.Close(); cErr != nil {
			err = errors.Join(err, cErr)
		}
		r.setReplicaErr(err.Error())
		return err
	}
	r.swapReplica(cand, trimmed, "")
	return nil
}

func (r *Reader) swapReplica(next *sql.DB, dsn, lastErr string) {
	r.replicaMu.Lock()
	old := r.replicaDB
	r.replicaDB = next
	r.replicaDSN = dsn
	r.replicaErr = lastErr
	r.replicaMu.Unlock()
	if old != nil {
		if err := old.Close(); err != nil {
			r.setReplicaErr(err.Error())
		}
	}
}

func (r *Reader) setReplicaErr(msg string) {
	r.replicaMu.Lock()
	r.replicaErr = msg
	r.replicaMu.Unlock()
}

func (r *Reader) activeReplica() *sql.DB {
	r.replicaMu.RLock()
	rep := r.replicaDB
	r.replicaMu.RUnlock()
	return rep
}

// ReplicaStats reports read-replica utilization counters for the log reader.
func (r *Reader) ReplicaStats() (enabled bool, queries, fallbacks uint64, lastErr string) {
	if r == nil {
		return false, 0, 0, ""
	}
	r.replicaMu.RLock()
	enabled = r.replicaDB != nil
	lastErr = r.replicaErr
	r.replicaMu.RUnlock()
	return enabled, r.replicaQueries.Load(), r.replicaFallbacks.Load(), lastErr
}

// Recent returns the newest log events, most recent first, up to limit, optionally
// filtered to a single subsystem (empty matches all subsystems).
func (r *Reader) Recent(ctx context.Context, subsystem string, limit int64) ([]LogEntry, error) {
	if err := ensureLogTable(ctx, r.db); err != nil {
		return nil, err
	}
	if subsystem != "" {
		return r.readQuery(ctx,
			`SELECT occurred_at_ns, level, subsystem, event, user, remote_addr, err
			 FROM system_logs WHERE subsystem = ? ORDER BY occurred_at_ns DESC, id DESC LIMIT ?`,
			subsystem, clampLogLimit(limit),
		)
	}
	return r.readQuery(ctx,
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
	return r.readQuery(ctx,
		`SELECT occurred_at_ns, level, subsystem, event, user, remote_addr, err
		 FROM system_logs WHERE event = ? ORDER BY occurred_at_ns DESC, id DESC LIMIT ?`,
		event, clampLogLimit(limit),
	)
}

func (r *Reader) readQuery(ctx context.Context, stmt string, args ...any) ([]LogEntry, error) {
	rep := r.activeReplica()
	if rep == nil {
		return r.queryOn(ctx, r.db, stmt, args...)
	}
	entries, err := r.queryOn(ctx, rep, stmt, args...)
	if err == nil {
		r.replicaQueries.Add(1)
		return entries, nil
	}
	r.replicaFallbacks.Add(1)
	r.setReplicaErr(err.Error())
	return r.queryOn(ctx, r.db, stmt, args...)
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

func (r *Reader) queryOn(ctx context.Context, db *sql.DB, stmt string, args ...any) ([]LogEntry, error) {
	rows, err := db.QueryContext(ctx, stmt, args...)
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

// Close closes the underlying MariaDB primary and replica reader pools.
func (r *Reader) Close() error {
	if r == nil {
		return nil
	}
	r.replicaMu.Lock()
	rep := r.replicaDB
	r.replicaDB = nil
	r.replicaMu.Unlock()
	var repErr, dbErr error
	if rep != nil {
		repErr = rep.Close()
	}
	if r.db != nil {
		dbErr = r.db.Close()
	}
	return errors.Join(repErr, dbErr)
}
