package relay

import (
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"hermex/internal/atomicfile"
	"hermex/internal/logging"
	"hermex/internal/mailreport"
)

func readOnlyLegacyDSN(path string) string {
	return "file:" + path + "?_pragma=query_only(1)&_pragma=busy_timeout(5000)"
}

// MigrateLegacySQLite copies any remaining queue items, reporting counters, and
// MTA-STS cache entries from a pre-MariaDB relay.sqlite3 spool into sp once,
// then renames the legacy SQLite files with a .migrated suffix.
func MigrateLegacySQLite(sp *Spool, legacyPath string, logger *logging.Logger) (int, error) {
	if sp == nil || !sp.mysql || strings.TrimSpace(legacyPath) == "" {
		return 0, nil
	}
	ok, err := legacyFileExists(legacyPath)
	if err != nil || !ok {
		return 0, err
	}
	copied, err := copyLegacySQLiteIntoMariaDB(sp.db, legacyPath)
	if err != nil {
		return copied, err
	}
	if err := renameLegacySpoolFiles(legacyPath); err != nil {
		return copied, err
	}
	logLegacyMigration(logger, legacyPath, copied)
	return copied, nil
}

func legacyFileExists(legacyPath string) (bool, error) {
	info, err := os.Stat(legacyPath)
	if errors.Is(err, fs.ErrNotExist) || (info != nil && info.IsDir()) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("relay: stat legacy spool %s: %w", legacyPath, err)
	}
	return true, nil
}

func copyLegacySQLiteIntoMariaDB(dst *sql.DB, legacyPath string) (int, error) {
	src, err := sql.Open("sqlite", readOnlyLegacyDSN(legacyPath))
	if err != nil {
		return 0, fmt.Errorf("relay: open legacy spool %s: %w", legacyPath, err)
	}
	copied, impErr := importAllLegacyTables(src, dst)
	closeErr := src.Close()
	if impErr != nil {
		return copied, errors.Join(impErr, closeErr)
	}
	return copied, closeErr
}

func logLegacyMigration(logger *logging.Logger, legacyPath string, copied int) {
	if logger == nil {
		return
	}
	logger.Emit(logging.Event{
		Level:     logging.LevelInfo,
		Subsystem: logging.MTA,
		Name:      "relay.legacy_sqlite_migrated",
		Fields: logging.Fields{
			"legacy_path":         legacyPath,
			"imported_recipients": copied,
		},
	})
}

func importAllLegacyTables(src, dst *sql.DB) (copied int, err error) {
	tx, err := dst.Begin()
	if err != nil {
		return 0, err
	}
	defer rollbackTx(tx, &err)

	copied, err = importLegacyQueue(src, tx)
	if err != nil {
		return 0, err
	}
	if err := importLegacyTLSRPT(src, tx); err != nil {
		return 0, err
	}
	if err := importLegacyDMARC(src, tx); err != nil {
		return 0, err
	}
	if err := importLegacyMTASTS(src, tx); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return copied, nil
}

func legacyHasTable(src *sql.DB, table string) (bool, error) {
	var name string
	err := src.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return name == table, nil
}

func legacyTableColumns(src *sql.DB, table string) (map[string]bool, error) {
	// #nosec G202 -- callers pass fixed internal table literals
	rows, err := src.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	cols := map[string]bool{}
	for rows.Next() {
		var cid, notNull, pk int
		var name, ctype string
		var defVal sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notNull, &defVal, &pk); err != nil {
			return nil, err
		}
		cols[name] = true
	}
	return cols, rows.Err()
}

func importLegacyQueue(src *sql.DB, tx *sql.Tx) (int, error) {
	hasMsg, err := legacyHasTable(src, "messages")
	if err != nil || !hasMsg {
		return 0, err
	}
	hasRcpt, err := legacyHasTable(src, "recipients")
	if err != nil || !hasRcpt {
		return 0, err
	}
	idMap, err := copyLegacyMessages(src, tx)
	if err != nil {
		return 0, err
	}
	return copyLegacyRecipients(src, tx, idMap)
}

func copyLegacyMessages(src *sql.DB, tx *sql.Tx) (idMap map[int64]int64, err error) {
	cols, err := legacyTableColumns(src, "messages")
	if err != nil {
		return nil, err
	}
	retExpr, envidExpr := optionalTextExpr(cols, "ret"), optionalTextExpr(cols, "envid")
	// #nosec G202 -- column expressions are fixed internal literals or ''
	rows, err := src.Query(`SELECT id, envelope_from, body, enqueued_at, ` + retExpr + `, ` + envidExpr + ` FROM messages ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	idMap = map[int64]int64{}
	for rows.Next() {
		var oldID, enqueuedAt int64
		var from, ret, envid string
		var body []byte
		if err := rows.Scan(&oldID, &from, &body, &enqueuedAt, &ret, &envid); err != nil {
			return nil, err
		}
		res, err := tx.Exec(`INSERT INTO relay_messages (envelope_from, body, enqueued_at, ret, envid) VALUES (?, ?, ?, ?, ?)`,
			from, body, enqueuedAt, ret, envid)
		if err != nil {
			return nil, err
		}
		newID, err := res.LastInsertId()
		if err != nil {
			return nil, err
		}
		idMap[oldID] = newID
	}
	return idMap, rows.Err()
}

func copyLegacyRecipients(src *sql.DB, tx *sql.Tx, idMap map[int64]int64) (copied int, err error) {
	cols, err := legacyTableColumns(src, "recipients")
	if err != nil {
		return 0, err
	}
	q := buildLegacyRecipientSelect(cols)
	rows, err := src.Query(q)
	if err != nil {
		return 0, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var oldMsgID, nextAttempt, started int64
		var attempts, delivered, held int
		var rcpt, lastErr, notify, orcpt string
		if err := rows.Scan(&oldMsgID, &rcpt, &attempts, &nextAttempt, &lastErr, &notify, &orcpt, &started, &delivered, &held); err != nil {
			return 0, err
		}
		newMsgID, ok := idMap[oldMsgID]
		if !ok {
			continue
		}
		if err := execRelayStmt(tx, `
INSERT INTO relay_recipients (message_id, recipient, attempts, next_attempt, last_error, notify, orcpt, delivery_started, delivered, held)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			newMsgID, rcpt, attempts, nextAttempt, lastErr, notify, orcpt, started, delivered, held); err != nil {
			return 0, err
		}
		copied++
	}
	return copied, rows.Err()
}

func buildLegacyRecipientSelect(cols map[string]bool) string {
	return `SELECT message_id, recipient, attempts, next_attempt, last_error, ` +
		optionalTextExpr(cols, "notify") + `, ` +
		optionalTextExpr(cols, "orcpt") + `, ` +
		optionalIntExpr(cols, "delivery_started") + `, ` +
		optionalIntExpr(cols, "delivered") + `, ` +
		optionalIntExpr(cols, "held") + ` FROM recipients ORDER BY id`
}

func optionalTextExpr(cols map[string]bool, name string) string {
	if cols[name] {
		return name
	}
	return `''`
}

func optionalIntExpr(cols map[string]bool, name string) string {
	if cols[name] {
		return name
	}
	return `0`
}

func importLegacyTLSRPT(src *sql.DB, tx *sql.Tx) error {
	if ok, err := legacyHasTable(src, "tlsrpt_counters"); err != nil || !ok {
		if err != nil {
			return err
		}
	} else if err := copyLegacyTLSRPTCounters(src, tx); err != nil {
		return err
	}
	if ok, err := legacyHasTable(src, "tlsrpt_reports_sent"); err != nil || !ok {
		return err
	}
	return copyLegacyReportsSent(src, tx, "tlsrpt_reports_sent", "relay_tlsrpt_reports_sent")
}

func copyLegacyTLSRPTCounters(src *sql.DB, tx *sql.Tx) (err error) {
	rows, err := src.Query(`SELECT report_day, policy_domain, policy_type, mx_host, result_type, sessions FROM tlsrpt_counters`)
	if err != nil {
		return err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var day, dom, ptype, mx, rtype string
		var sessions int
		if err := rows.Scan(&day, &dom, &ptype, &mx, &rtype, &sessions); err != nil {
			return err
		}
		if err := execRelayStmt(tx, `
INSERT INTO relay_tlsrpt_counters (report_day, policy_domain, policy_type, mx_host, result_type, sessions)
VALUES (?, ?, ?, ?, ?, ?)
ON DUPLICATE KEY UPDATE sessions = sessions + VALUES(sessions)`,
			day, dom, ptype, mx, rtype, sessions); err != nil {
			return err
		}
	}
	return rows.Err()
}

func copyLegacyReportsSent(src *sql.DB, tx *sql.Tx, srcTable, dstTable string) (err error) {
	// #nosec G202 -- callers pass fixed internal table literals
	rows, err := src.Query(`SELECT report_day, policy_domain, sent_at FROM ` + srcTable)
	if err != nil {
		return err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var day, dom string
		var sentAt int64
		if err := rows.Scan(&day, &dom, &sentAt); err != nil {
			return err
		}
		// #nosec G202 -- callers pass fixed internal table literals
		if err := execRelayStmt(tx, `INSERT IGNORE INTO `+dstTable+` (report_day, policy_domain, sent_at) VALUES (?, ?, ?)`,
			day, dom, sentAt); err != nil {
			return err
		}
	}
	return rows.Err()
}

func importLegacyDMARC(src *sql.DB, tx *sql.Tx) error {
	if ok, err := legacyHasTable(src, "dmarc_counters"); err != nil || !ok {
		if err != nil {
			return err
		}
	} else if err := copyLegacyDMARCCounters(src, tx); err != nil {
		return err
	}
	if ok, err := legacyHasTable(src, "dmarc_reports_sent"); err != nil || !ok {
		return err
	}
	return copyLegacyReportsSent(src, tx, "dmarc_reports_sent", "relay_dmarc_reports_sent")
}

func copyLegacyDMARCCounters(src *sql.DB, tx *sql.Tx) (err error) {
	rows, err := src.Query(`
SELECT report_day, policy_domain, source_ip, envelope_from, dkim_eval, spf_eval, disposition, dkim_results, spf_results, messages
  FROM dmarc_counters`)
	if err != nil {
		return err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var day, dom, ip, envFrom, dkimEval, spfEval, disp, dkimRes, spfRes string
		var msgs int
		if err := rows.Scan(&day, &dom, &ip, &envFrom, &dkimEval, &spfEval, &disp, &dkimRes, &spfRes, &msgs); err != nil {
			return err
		}
		hash := dmarcCounterHash(DMARCObservation{
			PolicyDomain: dom, SourceIP: ip, EnvelopeFrom: envFrom,
			DKIM: dkimEval, SPF: spfEval, Disposition: disp,
			DKIMResults: []mailreport.AuthResult{}, SPFResults: []mailreport.AuthResult{},
		}, dkimRes, spfRes)
		if err := execRelayStmt(tx, `
INSERT INTO relay_dmarc_counters (report_day, policy_domain, key_hash, source_ip, envelope_from, dkim_eval, spf_eval, disposition, dkim_results, spf_results, messages)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON DUPLICATE KEY UPDATE messages = messages + VALUES(messages)`,
			day, dom, hash, ip, envFrom, dkimEval, spfEval, disp, dkimRes, spfRes, msgs); err != nil {
			return err
		}
	}
	return rows.Err()
}

func importLegacyMTASTS(src *sql.DB, tx *sql.Tx) (err error) {
	ok, err := legacyHasTable(src, "mtasts_cache")
	if err != nil || !ok {
		return err
	}
	rows, err := src.Query(`SELECT domain, body, expires FROM mtasts_cache`)
	if err != nil {
		return err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var domain, body string
		var expires int64
		if err := rows.Scan(&domain, &body, &expires); err != nil {
			return err
		}
		if err := execRelayStmt(tx, `INSERT IGNORE INTO relay_mtasts_cache (domain, body, expires) VALUES (?, ?, ?)`,
			domain, body, expires); err != nil {
			return err
		}
	}
	return rows.Err()
}

func renameLegacySpoolFiles(legacyPath string) error {
	base := filepath.Clean(legacyPath)
	suffixes := []string{"", "-wal", "-shm", ".init-lock"}
	for idx := range suffixes {
		src := base + suffixes[idx]
		if err := atomicfile.SyncRename(src, src+".migrated"); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("relay: archive legacy file %s: %w", src, err)
		}
	}
	return nil
}
