package relay

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "github.com/go-sql-driver/mysql"

	"hermex/internal/migrate"
)

//go:embed migrations/mariadb/*.sql
var mariadbMigrationFS embed.FS

var mariadbMigrations = migrate.MustLoadFS(mariadbMigrationFS, "migrations/mariadb")

const (
	relayMigrationTable = "relay_schema_migrations"
	relayMigrationLock  = "hermex_relay_schema_migrate"
)

func isMariaDBDSN(target string) bool {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" || strings.HasPrefix(trimmed, "file:") {
		return false
	}
	return strings.Contains(trimmed, "@tcp(") || strings.Contains(trimmed, "@unix(")
}

// OpenMariaDB opens the shared outbound relay spool backed by MariaDB and
// ensures its forward-only Expand-and-Contract schema migrations are applied.
func OpenMariaDB(dsn string) (*Spool, error) {
	if strings.TrimSpace(dsn) == "" {
		return nil, errors.New("relay: empty MariaDB DSN")
	}
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(32)
	db.SetMaxIdleConns(8)
	db.SetConnMaxLifetime(5 * time.Minute)
	sp := &Spool{db: db, mysql: true}
	if err := sp.ensureMariaDBSchema(); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return sp, nil
}

func (s *Spool) ensureMariaDBSchema() error {
	drv := &migrate.MySQLDriver{
		DB:       s.db,
		Table:    relayMigrationTable,
		LockName: relayMigrationLock,
	}
	if err := migrate.Run(context.Background(), drv, 0, mariadbMigrations); err != nil {
		return fmt.Errorf("relay: apply mariadb spool schema: %w", err)
	}
	return nil
}

func (s *Spool) table(base string) string {
	if s.mysql {
		return "relay_" + base
	}
	return base
}

type sqlExecer interface {
	Exec(query string, args ...any) (sql.Result, error)
}

func execRelayStmt(ex sqlExecer, query string, args ...any) error {
	res, err := ex.Exec(query, args...)
	if err != nil {
		return err
	}
	if res == nil {
		return errors.New("relay: nil sql result")
	}
	return nil
}

func dmarcCounterHash(o DMARCObservation, dkim, spf string) string {
	h := sha256.New()
	fields := []string{o.SourceIP, o.EnvelopeFrom, o.DKIM, o.SPF, o.Disposition, dkim, spf}
	for idx := range fields {
		n, err := h.Write([]byte(fields[idx]))
		if err == nil && n >= 0 {
			n, err = h.Write([]byte{0})
		}
		if err != nil || n < 0 {
			return ""
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (s *Spool) claimMariaDBLane(now time.Time, lane string, limit int) (got []Item, err error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer rollbackTx(tx, &err)

	rows, err := tx.Query(`
SELECT r.id, m.envelope_from, r.recipient, m.body, r.attempts, r.notify,
       r.orcpt, m.ret, m.envid, m.require_tls, m.enqueued_at, r.delay_notified,
       r.mt_priority, r.priority_lane,
       m.future_release_request, m.release_at, m.deliver_by_at, m.deliver_by_mode,
       m.deliver_by_trace, m.is_local_release, r.deliver_by_notified,
       m.traceparent, m.tracestate
  FROM relay_recipients r JOIN relay_messages m ON m.id = r.message_id
 WHERE r.priority_lane = ? AND r.next_attempt <= ? AND r.delivery_started = 0 AND r.delivered = 0 AND r.held = 0
 ORDER BY r.mt_priority DESC, r.next_attempt, r.id
 LIMIT ? FOR UPDATE SKIP LOCKED`, lane, now.Unix(), limit)
	if err != nil {
		return nil, err
	}
	items, scanErr := scanClaimRows(rows)
	if cerr := rows.Close(); scanErr == nil {
		scanErr = cerr
	}
	if scanErr != nil {
		return nil, scanErr
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return items, nil
}

func scanClaimRows(rows *sql.Rows) ([]Item, error) {
	var items []Item
	for rows.Next() {
		var it Item
		var reqTLS, delayNotif, dbTrace, isLocal, dbNotif int
		var enqUnix, relUnix, byUnix int64
		if err := rows.Scan(&it.RecipientID, &it.From, &it.Recipient, &it.Body, &it.Attempts, &it.Notify,
			&it.ORCPT, &it.RET, &it.ENVID, &reqTLS, &enqUnix, &delayNotif,
			&it.MTPriority, &it.PriorityLane,
			&it.FutureReleaseRequest, &relUnix, &byUnix, &it.DeliverByMode,
			&dbTrace, &isLocal, &dbNotif, &it.Traceparent, &it.Tracestate); err != nil {
			return nil, err
		}
		applyScannedFlags(&it, reqTLS, delayNotif, 0, enqUnix, relUnix, byUnix, dbTrace, isLocal, dbNotif)
		items = append(items, it)
	}
	return items, rows.Err()
}

func (s *Spool) tryMarkStartedMariaDB(recipientID int64, now time.Time) (claimed bool, err error) {
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer rollbackTx(tx, &err)

	var id int64
	err = tx.QueryRow(`
SELECT id FROM relay_recipients
 WHERE id = ? AND delivery_started = 0 AND delivered = 0 AND held = 0
 FOR UPDATE SKIP LOCKED`, recipientID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	res, err := tx.Exec(`UPDATE relay_recipients SET delivery_started = ? WHERE id = ?`, now.Unix(), recipientID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return n > 0, nil
}
