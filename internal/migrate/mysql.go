package migrate

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

const (
	defaultMySQLMigrateLock        = "hermex_schema_migrate"
	defaultMySQLMigrateLockTimeout = 30
	defaultMySQLMigrateTable       = "schema_migrations"
	maxMySQLLockNameLen            = 64

	schemaMigrationsDDL = "CREATE TABLE IF NOT EXISTS `schema_migrations` (" +
		"version INT UNSIGNED NOT NULL, " +
		"applied_at BIGINT NOT NULL, " +
		"min_compatible INT UNSIGNED DEFAULT NULL, " +
		"PRIMARY KEY (version)" +
		") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
)

// MySQLDriver migrates a MySQL/MariaDB database, recording applied versions and
// their compatibility floor in Table (default "schema_migrations") while
// serializing on LockName (default "hermex_schema_migrate").
type MySQLDriver struct {
	DB       *sql.DB
	Table    string
	LockName string

	conn     *sql.Conn
	heldLock string
}

func (d *MySQLDriver) lockName() string {
	if d.LockName != "" {
		return d.LockName
	}
	return defaultMySQLMigrateLock
}

func (d *MySQLDriver) resolveLockName(ctx context.Context, c *sql.Conn) string {
	if d.LockName != "" {
		return d.LockName
	}
	var dbName sql.NullString
	if err := c.QueryRowContext(ctx, "SELECT DATABASE()").Scan(&dbName); err != nil || !dbName.Valid || dbName.String == "" {
		return defaultMySQLMigrateLock
	}
	return scopedMySQLLockName(dbName.String)
}

func scopedMySQLLockName(dbName string) string {
	if dbName == "" {
		return defaultMySQLMigrateLock
	}
	candidate := defaultMySQLMigrateLock + ":" + dbName
	if len(candidate) <= maxMySQLLockNameLen {
		return candidate
	}
	sum := sha256.Sum256([]byte(dbName))
	return defaultMySQLMigrateLock + ":" + hex.EncodeToString(sum[:16])
}

func (d *MySQLDriver) tableName() (string, error) {
	tbl := d.Table
	if tbl == "" {
		return defaultMySQLMigrateTable, nil
	}
	if !isSafeSQLIdent(tbl) {
		return "", fmt.Errorf("migrate: invalid migration table name %q", tbl)
	}
	return tbl, nil
}

func isSafeSQLIdent(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isIdentChar(s[i]) {
			return false
		}
	}
	return true
}

func isIdentChar(c byte) bool {
	if c >= 'a' && c <= 'z' {
		return true
	}
	if c >= 'A' && c <= 'Z' {
		return true
	}
	return (c >= '0' && c <= '9') || c == '_'
}

// execStmt executes a query cleanly without ignoring the sql.Result value.
func execStmt(ctx context.Context, ex execer, query string, args ...any) error {
	res, err := ex.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	if res == nil {
		return errors.New("migrate: nil sql result")
	}
	return nil
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

type queryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// State ensures the bookkeeping table has the min_compatible column and reads
// the latest applied (Version, MinCompatible) state without taking the lock.
func (d *MySQLDriver) State(ctx context.Context) (State, error) {
	tbl, err := d.tableName()
	if err != nil {
		return State{}, err
	}
	st, rErr := readMySQLState(ctx, d.DB, tbl)
	if rErr == nil {
		return st, nil
	}
	if ensureErr := ensureMySQLMigrationsTable(ctx, d.DB, tbl); ensureErr != nil {
		return State{}, ensureErr
	}
	return readMySQLState(ctx, d.DB, tbl)
}

// Lock takes the advisory lock on a pinned connection, ensures the bookkeeping
// table, and re-reads the highest applied state under the lock.
func (d *MySQLDriver) Lock(ctx context.Context) (State, error) {
	tbl, err := d.tableName()
	if err != nil {
		return State{}, err
	}
	c, err := d.DB.Conn(ctx)
	if err != nil {
		return State{}, err
	}
	lockKey := d.resolveLockName(ctx, c)
	var got sql.NullInt64
	if err := c.QueryRowContext(ctx, "SELECT GET_LOCK(?, ?)", lockKey, defaultMySQLMigrateLockTimeout).Scan(&got); err != nil {
		return State{}, errors.Join(err, c.Close())
	}
	if got.Int64 != 1 {
		return State{}, errors.Join(fmt.Errorf("migrate: could not acquire advisory lock %q", lockKey), c.Close())
	}
	d.conn = c
	d.heldLock = lockKey
	if err := ensureMySQLMigrationsTable(ctx, c, tbl); err != nil {
		return State{}, errors.Join(err, d.Unlock(ctx, false))
	}
	st, err := readMySQLState(ctx, c, tbl)
	if err != nil {
		return State{}, errors.Join(err, d.Unlock(ctx, false))
	}
	return st, nil
}

// Apply runs the migration's steps (each auto-committing) and records its
// version along with the computed minCompatible floor.
func (d *MySQLDriver) Apply(ctx context.Context, m Migration, minCompatible int) error {
	tbl, err := d.tableName()
	if err != nil {
		return err
	}
	for idx := range m.Steps {
		if err := execStmt(ctx, d.conn, m.Steps[idx]); err != nil {
			return err
		}
	}
	// #nosec G202 -- tbl is validated by isSafeSQLIdent to match ^[A-Za-z0-9_]+$
	q := "INSERT INTO `" + tbl + "` (version, applied_at, min_compatible) VALUES (?, ?, ?)"
	return execStmt(ctx, d.conn, q, m.Version, time.Now().Unix(), minCompatible)
}

// Unlock releases the advisory lock and returns the connection. MySQL DDL
// auto-commits regardless of ok.
func (d *MySQLDriver) Unlock(ctx context.Context, ok bool) error {
	if d.conn == nil {
		return nil
	}
	c := d.conn
	lockKey := d.heldLock
	if lockKey == "" {
		lockKey = d.lockName()
	}
	d.conn = nil
	d.heldLock = ""
	res, err := c.ExecContext(ctx, "SELECT RELEASE_LOCK(?)", lockKey)
	if err == nil && res == nil && ok {
		err = errors.New("migrate: nil release lock result")
	}
	if cerr := c.Close(); err == nil {
		err = cerr
	}
	return err
}

func ensureMySQLMigrationsTable(ctx context.Context, ex execer, tbl string) error {
	// #nosec G202 -- tbl is validated by isSafeSQLIdent to match ^[A-Za-z0-9_]+$
	ddl := "CREATE TABLE IF NOT EXISTS `" + tbl + "` (" +
		"version INT UNSIGNED NOT NULL, " +
		"applied_at BIGINT NOT NULL, " +
		"min_compatible INT UNSIGNED DEFAULT NULL, " +
		"PRIMARY KEY (version)" +
		") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
	if err := execStmt(ctx, ex, ddl); err != nil {
		return err
	}
	// #nosec G202 -- tbl is validated by isSafeSQLIdent to match ^[A-Za-z0-9_]+$
	alter := "ALTER TABLE `" + tbl + "` ADD COLUMN IF NOT EXISTS min_compatible INT UNSIGNED DEFAULT NULL"
	return execStmt(ctx, ex, alter)
}

func readMySQLState(ctx context.Context, q queryer, tbl string) (State, error) {
	var ver int
	var minCompat sql.NullInt64
	// #nosec G202 -- tbl is validated by isSafeSQLIdent to match ^[A-Za-z0-9_]+$
	query := "SELECT version, COALESCE(min_compatible, version) FROM `" + tbl + "` ORDER BY version DESC LIMIT 1"
	err := q.QueryRowContext(ctx, query).Scan(&ver, &minCompat)
	if errors.Is(err, sql.ErrNoRows) {
		return State{}, nil
	}
	if err != nil {
		return State{}, err
	}
	return State{Version: ver, MinCompatible: int(minCompat.Int64)}, nil
}
