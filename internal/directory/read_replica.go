package directory

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"
	"hermex/internal/logging"
)

const (
	replicaMaxOpenConns = 8
	replicaMaxIdleConns = 4
	replicaConnLifetime = 5 * time.Minute
	replicaPingTimeout  = 3 * time.Second
)

// ReadReplicaStatus exposes sanitized health and utilization metrics for the
// optional MariaDB read-replica pool without ever disclosing DSN credentials.
type ReadReplicaStatus struct {
	Enabled      bool   `json:"enabled"`
	Configured   bool   `json:"configured"`
	Connected    bool   `json:"connected"`
	Target       string `json:"target,omitempty"`
	Queries      uint64 `json:"queries"`
	Fallbacks    uint64 `json:"fallbacks"`
	LastError    string `json:"last_error,omitempty"`
	UpdatedAt    int64  `json:"updated_at,omitempty"`
	LogEnabled   bool   `json:"log_enabled,omitempty"`
	LogQueries   uint64 `json:"log_queries,omitempty"`
	LogFallbacks uint64 `json:"log_fallbacks,omitempty"`
	LogLastError string `json:"log_last_error,omitempty"`
}

// SetReadReplicaDSN validates, connects, pings, and atomically swaps the
// read-replica pool used for heavy read-only report/search queries. An empty DSN
// clears the replica and routes all queries to the primary database.
func (d *SQLDirectory) SetReadReplicaDSN(dsn string) error {
	if d == nil {
		return nil
	}
	trimmed := strings.TrimSpace(dsn)
	if trimmed == "" {
		d.swapReplica(nil, "", "", time.Now().Unix())
		return nil
	}
	if _, err := mysqldriver.ParseDSN(trimmed); err != nil {
		d.recordReplicaError(err.Error())
		return err
	}
	cand, err := sql.Open("mysql", trimmed)
	if err != nil {
		d.recordReplicaError(err.Error())
		return err
	}
	cand.SetMaxOpenConns(replicaMaxOpenConns)
	cand.SetMaxIdleConns(replicaMaxIdleConns)
	cand.SetConnMaxLifetime(replicaConnLifetime)
	ctx, cancel := context.WithTimeout(context.Background(), replicaPingTimeout)
	defer cancel()
	if err := cand.PingContext(ctx); err != nil {
		if cErr := cand.Close(); cErr != nil {
			err = errors.Join(err, cErr)
		}
		d.recordReplicaError(err.Error())
		return err
	}
	d.swapReplica(cand, trimmed, "", time.Now().Unix())
	return nil
}

func (d *SQLDirectory) swapReplica(next *sql.DB, dsn, lastErr string, now int64) {
	d.replicaMu.Lock()
	old := d.replicaDB
	d.replicaDB = next
	d.replicaDSN = dsn
	d.replicaTarget = sanitizeDSNTarget(dsn)
	d.replicaErr = lastErr
	d.replicaUpdatedAt = now
	d.replicaMu.Unlock()
	if old != nil {
		if err := old.Close(); err != nil {
			d.warn("read_replica.close", err, nil)
		}
	}
}

func (d *SQLDirectory) recordReplicaError(msg string) {
	d.replicaMu.Lock()
	d.replicaErr = msg
	d.replicaUpdatedAt = time.Now().Unix()
	d.replicaMu.Unlock()
}

func (d *SQLDirectory) activeReplica() *sql.DB {
	d.replicaMu.RLock()
	rep := d.replicaDB
	d.replicaMu.RUnlock()
	return rep
}

// ReadReplicaStatus reports sanitized read-replica configuration and counters.
func (d *SQLDirectory) ReadReplicaStatus() ReadReplicaStatus {
	if d == nil {
		return ReadReplicaStatus{}
	}
	d.replicaMu.RLock()
	active := d.replicaDB != nil
	target := d.replicaTarget
	lastErr := d.replicaErr
	updatedAt := d.replicaUpdatedAt
	configured := strings.TrimSpace(d.replicaDSN) != ""
	d.replicaMu.RUnlock()
	return ReadReplicaStatus{
		Enabled:    active,
		Configured: configured,
		Connected:  active,
		Target:     target,
		Queries:    d.replicaQueries.Load(),
		Fallbacks:  d.replicaFallbacks.Load(),
		LastError:  lastErr,
		UpdatedAt:  updatedAt,
	}
}

// CloseReadReplica closes any active read-replica pool attached to d.
func (d *SQLDirectory) CloseReadReplica() error {
	if d == nil {
		return nil
	}
	d.replicaMu.Lock()
	old := d.replicaDB
	d.replicaDB = nil
	d.replicaMu.Unlock()
	if old != nil {
		return old.Close()
	}
	return nil
}

// readQuery runs a read-only report query against the active read replica,
// falling back transparently to the primary pool if the replica errors.
func (d *SQLDirectory) readQuery(query string, args ...any) (*sql.Rows, error) {
	rep := d.activeReplica()
	if rep == nil {
		return d.db.Query(query, args...)
	}
	rows, err := rep.Query(query, args...)
	if err == nil {
		d.replicaQueries.Add(1)
		return rows, nil
	}
	d.replicaFallbacks.Add(1)
	d.recordReplicaError(err.Error())
	d.warn("read_replica.fallback", err, logging.Fields{"op": "query"})
	return d.db.Query(query, args...)
}

// readQueryRowScan runs a single-row read-only report query against the active
// read replica, falling back to the primary pool on non-ErrNoRows errors.
func (d *SQLDirectory) readQueryRowScan(query string, args []any, scan func(*sql.Row) error) error {
	rep := d.activeReplica()
	if rep == nil {
		return scan(d.db.QueryRow(query, args...))
	}
	err := scan(rep.QueryRow(query, args...))
	if err == nil || errors.Is(err, sql.ErrNoRows) {
		d.replicaQueries.Add(1)
		return err
	}
	d.replicaFallbacks.Add(1)
	d.recordReplicaError(err.Error())
	d.warn("read_replica.fallback", err, logging.Fields{"op": "query_row"})
	return scan(d.db.QueryRow(query, args...))
}

func sanitizeDSNTarget(dsn string) string {
	trimmed := strings.TrimSpace(dsn)
	if trimmed == "" {
		return ""
	}
	cfg, err := mysqldriver.ParseDSN(trimmed)
	if err != nil {
		return ""
	}
	if cfg.DBName == "" {
		return cfg.Addr
	}
	return cfg.Addr + "/" + cfg.DBName
}
