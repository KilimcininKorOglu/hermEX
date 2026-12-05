package migrate

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"strings"
)

// SQLiteVersion reads and writes a SQLite database's recorded schema state
// (Version and MinCompatible). Write operates on the migration connection so it
// commits atomically inside the migration transaction.
type SQLiteVersion struct {
	Read  func(ctx context.Context, c *sql.Conn) (State, error)
	Write func(ctx context.Context, c *sql.Conn, s State) error
}

// UserVersion is the SQLiteVersion backed by SQLite's header fields:
// PRAGMA user_version stores Version and PRAGMA application_id stores
// MinCompatible, so no extra table or B-tree page is created. Legacy databases
// with application_id = 0 fail closed with MinCompatible = Version.
func UserVersion() SQLiteVersion {
	return SQLiteVersion{
		Read:  readSQLiteUserState,
		Write: writeSQLiteUserState,
	}
}

func readSQLiteUserState(ctx context.Context, c *sql.Conn) (State, error) {
	var v int
	if err := c.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return State{}, err
	}
	if v == 0 {
		return State{}, nil
	}
	var appID int
	if err := c.QueryRowContext(ctx, "PRAGMA application_id").Scan(&appID); err != nil {
		return State{}, err
	}
	minCompat := v
	if appID > 0 && appID <= v {
		minCompat = appID
	}
	return State{Version: v, MinCompatible: minCompat}, nil
}

func writeSQLiteUserState(ctx context.Context, c *sql.Conn, s State) error {
	// PRAGMA does not accept bound parameters; Version and EffectiveMinCompatible
	// are trusted ints validated before Run applies migrations.
	if err := execStmt(ctx, c, fmt.Sprintf("PRAGMA user_version=%d", s.Version)); err != nil {
		return err
	}
	return execStmt(ctx, c, fmt.Sprintf("PRAGMA application_id=%d", s.EffectiveMinCompatible()))
}

// SQLiteDriver migrates a SQLite database inside an immediate write
// transaction so schema changes and compatibility metadata commit atomically.
type SQLiteDriver struct {
	DB  *sql.DB
	Ver SQLiteVersion

	conn *sql.Conn
}

// State reads the recorded (Version, MinCompatible) state without taking a write lock.
func (d *SQLiteDriver) State(ctx context.Context) (st State, err error) {
	c, err := d.DB.Conn(ctx)
	if err != nil {
		return State{}, err
	}
	defer func() {
		if cerr := c.Close(); cerr != nil {
			err = errors.Join(err, cerr)
		}
	}()
	return d.Ver.Read(ctx, c)
}

// Lock pins a connection, opens an immediate write transaction, and re-reads the
// authoritative state inside the lock.
func (d *SQLiteDriver) Lock(ctx context.Context) (State, error) {
	c, err := d.DB.Conn(ctx)
	if err != nil {
		return State{}, err
	}
	if _, err := c.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return State{}, errors.Join(err, c.Close())
	}
	d.conn = c
	st, err := d.Ver.Read(ctx, c)
	if err != nil {
		return State{}, errors.Join(err, d.Unlock(ctx, false))
	}
	return st, nil
}

// Apply runs the migration's steps and records the updated state inside the
// active write transaction.
func (d *SQLiteDriver) Apply(ctx context.Context, m Migration, minCompatible int) error {
	for idx := range m.Steps {
		if err := execStmt(ctx, d.conn, m.Steps[idx]); err != nil {
			return err
		}
	}
	return d.Ver.Write(ctx, d.conn, State{Version: m.Version, MinCompatible: minCompatible})
}

// Unlock commits (ok) or rolls back the transaction and releases the connection.
func (d *SQLiteDriver) Unlock(ctx context.Context, ok bool) error {
	if d.conn == nil {
		return nil
	}
	c := d.conn
	d.conn = nil
	var err error
	if ok {
		err = execOn(ctx, c, "COMMIT")
	}
	if !ok || err != nil {
		if rerr := execOn(ctx, c, "ROLLBACK"); rerr != nil && !strings.Contains(rerr.Error(), "no transaction is active") {
			err = errors.Join(err, rerr, discard(c))
		}
	}
	if cerr := c.Close(); err == nil {
		err = cerr
	}
	return err
}

func execOn(ctx context.Context, c *sql.Conn, stmt string) error {
	_, err := c.ExecContext(ctx, stmt)
	return err
}

// discard marks c bad, so the pool closes it instead of reusing it.
func discard(c *sql.Conn) error {
	err := c.Raw(func(any) error { return driver.ErrBadConn })
	if errors.Is(err, driver.ErrBadConn) {
		return nil
	}
	return err
}
