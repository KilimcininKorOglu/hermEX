package objectstore

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"sync/atomic"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// sqliteContentionThreshold marks the Begin/BeginTx wait duration above which
// a successful lock acquisition counts as SQLite lock contention.
const sqliteContentionThreshold = 10 * time.Millisecond

var (
	sqliteBusyTotal       atomic.Uint64
	sqliteContentionTotal atomic.Uint64
	sqliteLockWaitNanos   atomic.Uint64
	flockBusyTotal        atomic.Uint64
	flockContentionTotal  atomic.Uint64
)

// LockStats captures monotonic process-wide SQLite and mailbox flock contention
// counters exported to Prometheus and consumed by hermex-bench.
type LockStats struct {
	SQLiteBusyTotal       uint64 `json:"sqlite_busy_total"`
	SQLiteContentionTotal uint64 `json:"sqlite_contention_total"`
	SQLiteLockWaitNanos   uint64 `json:"sqlite_lock_wait_nanos"`
	FlockBusyTotal        uint64 `json:"flock_busy_total"`
	FlockContentionTotal  uint64 `json:"flock_contention_total"`
}

// LockMetrics returns a snapshot of the process-wide SQLite and flock counters.
func LockMetrics() LockStats {
	return LockStats{
		SQLiteBusyTotal:       sqliteBusyTotal.Load(),
		SQLiteContentionTotal: sqliteContentionTotal.Load(),
		SQLiteLockWaitNanos:   sqliteLockWaitNanos.Load(),
		FlockBusyTotal:        flockBusyTotal.Load(),
		FlockContentionTotal:  flockContentionTotal.Load(),
	}
}

// IsSQLiteBusyError reports whether err represents a SQLite busy or locked error.
func IsSQLiteBusyError(err error) bool {
	if err == nil {
		return false
	}
	var se *sqlite.Error
	if errors.As(err, &se) {
		code := se.Code() & 0xff
		if code == sqlite3.SQLITE_BUSY || code == sqlite3.SQLITE_LOCKED {
			return true
		}
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "sqlite_busy") ||
		strings.Contains(msg, "sqlite_locked") ||
		strings.Contains(msg, "database is locked") ||
		strings.Contains(msg, "database table is locked")
}

func recordSQLiteIfBusy(err error) {
	if IsSQLiteBusyError(err) {
		sqliteBusyTotal.Add(1)
	}
}

func recordSQLiteBegin(elapsed time.Duration, err error) {
	if IsSQLiteBusyError(err) {
		sqliteBusyTotal.Add(1)
		sqliteContentionTotal.Add(1)
		sqliteLockWaitNanos.Add(uint64(elapsed))
		return
	}
	if elapsed >= sqliteContentionThreshold {
		sqliteContentionTotal.Add(1)
		sqliteLockWaitNanos.Add(uint64(elapsed))
	}
}

func recordFlockContention(wait time.Duration, timedOut bool) {
	flockContentionTotal.Add(1)
	if wait > 0 {
		sqliteLockWaitNanos.Add(uint64(wait))
	}
	if timedOut {
		flockBusyTotal.Add(1)
	}
}

func openMetricsDB(dsn string) *sql.DB {
	return sql.OpenDB(&metricsConnector{dsn: dsn, drv: &sqlite.Driver{}})
}

type metricsConnector struct {
	dsn string
	drv *sqlite.Driver
}

func (c *metricsConnector) Connect(_ context.Context) (driver.Conn, error) {
	conn, err := c.drv.Open(c.dsn)
	if err != nil {
		recordSQLiteIfBusy(err)
		return nil, err
	}
	return &metricsConn{inner: conn}, nil
}

func (c *metricsConnector) Driver() driver.Driver {
	return c.drv
}

type metricsConn struct {
	inner driver.Conn
}

func (c *metricsConn) Prepare(query string) (driver.Stmt, error) {
	st, err := c.inner.Prepare(query)
	if err != nil {
		recordSQLiteIfBusy(err)
		return nil, err
	}
	return &metricsStmt{inner: st}, nil
}

func (c *metricsConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	pc, ok := c.inner.(driver.ConnPrepareContext)
	if !ok {
		return c.Prepare(query)
	}
	st, err := pc.PrepareContext(ctx, query)
	if err != nil {
		recordSQLiteIfBusy(err)
		return nil, err
	}
	return &metricsStmt{inner: st}, nil
}

func (c *metricsConn) Close() error {
	return c.inner.Close()
}

func (c *metricsConn) Begin() (driver.Tx, error) {
	start := time.Now()
	tx, err := c.inner.Begin() //nolint:staticcheck // fallback required by driver.Conn interface
	recordSQLiteBegin(time.Since(start), err)
	return tx, err
}

func (c *metricsConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	bt, ok := c.inner.(driver.ConnBeginTx)
	if !ok {
		return c.Begin()
	}
	start := time.Now()
	tx, err := bt.BeginTx(ctx, opts)
	recordSQLiteBegin(time.Since(start), err)
	return tx, err
}

func (c *metricsConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	ec, ok := c.inner.(driver.ExecerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	res, err := ec.ExecContext(ctx, query, args)
	if err != nil && !errors.Is(err, driver.ErrSkip) {
		recordSQLiteIfBusy(err)
	}
	return res, err
}

func (c *metricsConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	qc, ok := c.inner.(driver.QueryerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	rows, err := qc.QueryContext(ctx, query, args)
	if err != nil && !errors.Is(err, driver.ErrSkip) {
		recordSQLiteIfBusy(err)
	}
	return rows, err
}

func (c *metricsConn) Ping(ctx context.Context) error {
	p, ok := c.inner.(driver.Pinger)
	if !ok {
		return nil
	}
	err := p.Ping(ctx)
	recordSQLiteIfBusy(err)
	return err
}

func (c *metricsConn) CheckNamedValue(nv *driver.NamedValue) error {
	chk, ok := c.inner.(driver.NamedValueChecker)
	if !ok {
		return driver.ErrSkip
	}
	return chk.CheckNamedValue(nv)
}

func (c *metricsConn) ResetSession(ctx context.Context) error {
	rs, ok := c.inner.(driver.SessionResetter)
	if !ok {
		return nil
	}
	return rs.ResetSession(ctx)
}

type metricsStmt struct {
	inner driver.Stmt
}

func (s *metricsStmt) Close() error {
	return s.inner.Close()
}

func (s *metricsStmt) NumInput() int {
	return s.inner.NumInput()
}

func (s *metricsStmt) Exec(args []driver.Value) (driver.Result, error) {
	res, err := s.inner.Exec(args) //nolint:staticcheck // fallback required by driver.Stmt interface
	recordSQLiteIfBusy(err)
	return res, err
}

func (s *metricsStmt) Query(args []driver.Value) (driver.Rows, error) {
	rows, err := s.inner.Query(args) //nolint:staticcheck // fallback required by driver.Stmt interface
	recordSQLiteIfBusy(err)
	return rows, err
}

func (s *metricsStmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	ec, ok := s.inner.(driver.StmtExecContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	res, err := ec.ExecContext(ctx, args)
	if err != nil && !errors.Is(err, driver.ErrSkip) {
		recordSQLiteIfBusy(err)
	}
	return res, err
}

func (s *metricsStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	qc, ok := s.inner.(driver.StmtQueryContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	rows, err := qc.QueryContext(ctx, args)
	if err != nil && !errors.Is(err, driver.ErrSkip) {
		recordSQLiteIfBusy(err)
	}
	return rows, err
}
