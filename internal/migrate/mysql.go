package migrate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

const mysqlMigrateLock = "hermex_schema_migrate"

const schemaMigrationsDDL = `CREATE TABLE IF NOT EXISTS schema_migrations (
	version        INT UNSIGNED NOT NULL,
	applied_at     BIGINT NOT NULL,
	min_compatible INT UNSIGNED DEFAULT NULL,
	PRIMARY KEY (version)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`

const schemaMigrationsCompatAlter = `ALTER TABLE schema_migrations ADD COLUMN IF NOT EXISTS min_compatible INT UNSIGNED DEFAULT NULL`

// MySQLDriver migrates a MySQL/MariaDB database, recording applied versions and
// their compatibility floor in a schema_migrations table.
type MySQLDriver struct {
	DB *sql.DB

	conn *sql.Conn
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
	st, err := readMySQLState(ctx, d.DB)
	if err == nil {
		return st, nil
	}
	if ensureErr := ensureMySQLMigrationsTable(ctx, d.DB); ensureErr != nil {
		return State{}, ensureErr
	}
	return readMySQLState(ctx, d.DB)
}

// Lock takes the advisory lock on a pinned connection, ensures the bookkeeping
// table, and re-reads the highest applied state under the lock.
func (d *MySQLDriver) Lock(ctx context.Context) (State, error) {
	c, err := d.DB.Conn(ctx)
	if err != nil {
		return State{}, err
	}
	var got sql.NullInt64
	if err := c.QueryRowContext(ctx, "SELECT GET_LOCK(?, ?)", mysqlMigrateLock, 10).Scan(&got); err != nil {
		return State{}, errors.Join(err, c.Close())
	}
	if got.Int64 != 1 {
		return State{}, errors.Join(fmt.Errorf("migrate: could not acquire advisory lock %q", mysqlMigrateLock), c.Close())
	}
	d.conn = c
	if err := ensureMySQLMigrationsTable(ctx, c); err != nil {
		return State{}, errors.Join(err, d.Unlock(ctx, false))
	}
	st, err := readMySQLState(ctx, c)
	if err != nil {
		return State{}, errors.Join(err, d.Unlock(ctx, false))
	}
	return st, nil
}

// Apply runs the migration's steps (each auto-committing) and records its
// version along with the computed minCompatible floor.
func (d *MySQLDriver) Apply(ctx context.Context, m Migration, minCompatible int) error {
	for idx := range m.Steps {
		if err := execStmt(ctx, d.conn, m.Steps[idx]); err != nil {
			return err
		}
	}
	return execStmt(ctx, d.conn,
		"INSERT INTO schema_migrations (version, applied_at, min_compatible) VALUES (?, ?, ?)",
		m.Version, time.Now().Unix(), minCompatible)
}

// Unlock releases the advisory lock and returns the connection. MySQL DDL
// auto-commits regardless of ok.
func (d *MySQLDriver) Unlock(ctx context.Context, ok bool) error {
	if d.conn == nil {
		return nil
	}
	if d.conn == nil {
		return nil
	}
	c := d.conn
	d.conn = nil
	_, err := c.ExecContext(ctx, "SELECT RELEASE_LOCK(?)", mysqlMigrateLock)
	if cerr := c.Close(); err == nil {
		err = cerr
	}
	return err
}

func ensureMySQLMigrationsTable(ctx context.Context, ex execer) error {
	if err := execStmt(ctx, ex, schemaMigrationsDDL); err != nil {
		return err
	}
	return execStmt(ctx, ex, schemaMigrationsCompatAlter)
}

func readMySQLState(ctx context.Context, q queryer) (State, error) {
	var ver int
	var minCompat sql.NullInt64
	err := q.QueryRowContext(ctx,
		"SELECT version, COALESCE(min_compatible, version) FROM schema_migrations ORDER BY version DESC LIMIT 1").
		Scan(&ver, &minCompat)
	if errors.Is(err, sql.ErrNoRows) {
		return State{}, nil
	}
	if err != nil {
		return State{}, err
	}
	return State{Version: ver, MinCompatible: int(minCompat.Int64)}, nil
}
