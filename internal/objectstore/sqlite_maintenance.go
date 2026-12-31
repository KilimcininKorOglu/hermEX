package objectstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// WAL checkpoint mode constants for MaintainMailbox.
const (
	WALCheckpointOff      = "off"
	WALCheckpointPassive  = "passive"
	WALCheckpointTruncate = "truncate"
)

// SQLiteMaintenanceOptions configures one safe online SQLite integrity and WAL maintenance pass.
// Destructive database recovery (RecoverMailboxDatabases) is intentionally excluded and never runs automatically.
type SQLiteMaintenanceOptions struct {
	CheckFTS          bool   `json:"check_fts"`
	CheckContent      bool   `json:"check_content"`
	WALCheckpointMode string `json:"wal_checkpoint_mode"`
	AutoRepair        bool   `json:"auto_repair"`
	AutoRebuildFTS    bool   `json:"auto_rebuild_fts"`
	FTSOptimize       bool   `json:"fts_optimize"`
}

// MailboxMaintenanceReport summarizes one mailbox's SQLite integrity check, FTS5 verification,
// WAL checkpoint sizes, and optional non-destructive repairs.
type MailboxMaintenanceReport struct {
	Maildir          string    `json:"maildir"`
	Findings         []Finding `json:"findings"`
	FTSChecked       bool      `json:"fts_checked"`
	FTSCorrupt       bool      `json:"fts_corrupt"`
	FTSRebuilt       bool      `json:"fts_rebuilt"`
	FTSOptimized     bool      `json:"fts_optimized"`
	WALChecked       bool      `json:"wal_checked"`
	WALBytesBefore   int64     `json:"wal_bytes_before"`
	WALBytesAfter    int64     `json:"wal_bytes_after"`
	WALBusy          bool      `json:"wal_busy"`
	WALCheckpointed  int       `json:"wal_checkpointed"`
	Repaired         bool      `json:"repaired"`
	FoldersReindexed int       `json:"folders_reindexed"`
	ContentRemoved   int       `json:"content_removed"`
	Busy             bool      `json:"busy"`
	Error            string    `json:"error,omitempty"`
}

// MaintainMailbox verifies both SQLite files, optionally checks FTS5 and content files,
// checkpoints WAL logs according to opts.WALCheckpointMode, and optionally performs
// non-destructive index/FTS repairs while skipping busy mailboxes.
func MaintainMailbox(ctx context.Context, dir string, opts SQLiteMaintenanceOptions) (MailboxMaintenanceReport, error) {
	rep := MailboxMaintenanceReport{Maildir: dir, Findings: []Finding{}}
	if _, err := os.Stat(filepath.Join(dir, objectsDBName)); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return rep, ErrNotProvisioned
		}
		return rep, err
	}
	opts = normalizeMaintOptions(opts)
	healthy, err := inspectMailboxForMaintenance(dir, opts, &rep)
	if err != nil {
		return rep, err
	}
	if !healthy {
		return rep, nil
	}
	if err := runOptionalMaintenanceActions(ctx, dir, opts, &rep); err != nil {
		return rep, err
	}
	if err := checkpointMailboxWAL(dir, opts.WALCheckpointMode, &rep); err != nil {
		return rep, err
	}
	return rep, nil
}

func normalizeMaintOptions(opts SQLiteMaintenanceOptions) SQLiteMaintenanceOptions {
	mode := strings.ToLower(strings.TrimSpace(opts.WALCheckpointMode))
	if mode == "" {
		mode = WALCheckpointPassive
	}
	opts.WALCheckpointMode = mode
	return opts
}

func inspectMailboxForMaintenance(dir string, opts SQLiteMaintenanceOptions, rep *MailboxMaintenanceReport) (bool, error) {
	objdb, objFindings := openForCheck(dir, objectsDBName)
	idxdb, idxFindings := openIndexForMaintenance(dir, opts.CheckFTS, rep)
	defer closeChecked(objdb)
	defer closeChecked(idxdb)
	rep.Findings = append(rep.Findings, objFindings...)
	rep.Findings = append(rep.Findings, idxFindings...)
	if objdb == nil || idxdb == nil {
		return false, nil
	}
	cross, err := crossFindingsFiltered(dir, objdb, idxdb, opts.CheckContent)
	if err != nil {
		return false, err
	}
	rep.Findings = append(rep.Findings, cross...)
	if opts.CheckFTS && !rep.FTSCorrupt {
		checkMailboxFTS(dir, rep)
	}
	return true, nil
}

func openIndexForMaintenance(dir string, checkFTS bool, rep *MailboxMaintenanceReport) (*sql.DB, []Finding) {
	db, err := sql.Open("sqlite", readOnlyDSN(filepath.Join(dir, indexDBName)))
	if err != nil {
		return nil, []Finding{{Kind: FindingUnreadableDatabase, File: indexDBName, Count: 1, Detail: err.Error()}}
	}
	problems, err := integrityProblems(db)
	if err != nil {
		closeChecked(db)
		return nil, []Finding{{Kind: FindingUnreadableDatabase, File: indexDBName, Count: 1, Detail: err.Error()}}
	}
	if len(problems) == 0 {
		return db, nil
	}
	if checkFTS && allFTS5Problems(problems) {
		rep.FTSChecked = true
		rep.FTSCorrupt = true
		return db, []Finding{{Kind: FindingCorruptFTS, File: indexDBName, Count: len(problems), Detail: problems[0]}}
	}
	closeChecked(db)
	return nil, []Finding{{Kind: FindingCorruptDatabase, File: indexDBName, Count: len(problems), Detail: problems[0]}}
}

func allFTS5Problems(problems []string) bool {
	if len(problems) == 0 {
		return false
	}
	for _, msg := range problems {
		low := strings.ToLower(msg)
		if !strings.Contains(low, "fts5") && !strings.Contains(low, "message_fts") {
			return false
		}
	}
	return true
}

func crossFindingsFiltered(dir string, objdb, idxdb *sql.DB, checkContent bool) ([]Finding, error) {
	live, indexable, err := liveMessageIDs(objdb, idxdb)
	if err != nil {
		return nil, err
	}
	indexed, err := idSet(idxdb, `SELECT message_id FROM messages`)
	if err != nil {
		return nil, err
	}
	var out []Finding
	if f, ok := absentFinding(FindingOrphanIndexRow, indexDBName, indexed, live); ok {
		out = append(out, f)
	}
	if f, ok := absentFinding(FindingMissingIndexRow, objectsDBName, indexable, indexed); ok {
		out = append(out, f)
	}
	if !checkContent {
		return out, nil
	}
	missing, err := missingContentFinding(dir, objdb)
	if err != nil {
		return nil, err
	}
	if missing.Count > 0 {
		out = append(out, missing)
	}
	return out, nil
}

func checkMailboxFTS(dir string, rep *MailboxMaintenanceReport) {
	// FTS5 integrity-check uses SQLite's special INSERT command, so open without query_only.
	db, err := sql.Open("sqlite", ftsCheckDSN(filepath.Join(dir, indexDBName)))
	if err != nil {
		rep.Findings = append(rep.Findings, Finding{Kind: FindingUnreadableDatabase, File: indexDBName, Count: 1, Detail: err.Error()})
		return
	}
	var cerr error
	defer closeInto(db, &cerr)
	exists, qErr := hasFTSTable(db)
	if qErr != nil {
		rep.Findings = append(rep.Findings, Finding{Kind: FindingUnreadableDatabase, File: indexDBName, Count: 1, Detail: qErr.Error()})
		return
	}
	if !exists {
		return
	}
	rep.FTSChecked = true
	if _, err := db.Exec(`INSERT INTO message_fts(message_fts) VALUES('integrity-check')`); err != nil {
		rep.FTSCorrupt = true
		rep.Findings = append(rep.Findings, Finding{Kind: FindingCorruptFTS, File: indexDBName, Count: 1, Detail: err.Error()})
	}
}

func ftsCheckDSN(path string) string {
	return "file:" + path + "?_pragma=busy_timeout(5000)"
}

func hasFTSTable(db *sql.DB) (bool, error) {
	var name string
	err := db.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name='message_fts'`).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func runOptionalMaintenanceActions(ctx context.Context, dir string, opts SQLiteMaintenanceOptions, rep *MailboxMaintenanceReport) error {
	needRepair := opts.AutoRepair && hasRepairableCrossFindings(rep.Findings)
	needFTSRebuild := opts.AutoRebuildFTS && rep.FTSCorrupt
	needFTSOpt := shouldOptimizeFTS(opts, rep.FTSChecked, rep.FTSCorrupt, needFTSRebuild)
	if !needRepair && !needFTSRebuild && !needFTSOpt {
		return nil
	}
	return executeStoreMaintenanceActions(ctx, dir, opts, needRepair, needFTSRebuild, needFTSOpt, rep)
}

func shouldOptimizeFTS(opts SQLiteMaintenanceOptions, checked, corrupt, rebuilding bool) bool {
	return opts.FTSOptimize && checked && (!corrupt || rebuilding)
}

func executeStoreMaintenanceActions(ctx context.Context, dir string, opts SQLiteMaintenanceOptions, needRepair, needFTSRebuild, needFTSOpt bool, rep *MailboxMaintenanceReport) error {
	st, err := OpenExisting(dir)
	if err != nil {
		return err
	}
	defer closeCheckedStore(st)
	if needRepair {
		if err := applySafeMailboxRepair(st, rep); err != nil {
			return err
		}
	}
	if needFTSRebuild || needFTSOpt {
		if err := applyFTSMaintenance(ctx, st, needFTSRebuild, needFTSOpt, rep); err != nil {
			return err
		}
	}
	if rep.Repaired || rep.FTSRebuilt {
		return refreshPostMaintenanceFindings(dir, opts, rep)
	}
	return nil
}

func hasRepairableCrossFindings(findings []Finding) bool {
	for _, f := range findings {
		if f.Kind == FindingOrphanIndexRow || f.Kind == FindingMissingIndexRow {
			return true
		}
	}
	return false
}

func applySafeMailboxRepair(st *Store, rep *MailboxMaintenanceReport) error {
	rr, err := st.RepairMailbox()
	if errors.Is(err, ErrMailboxBusy) {
		rep.Busy = true
		return nil
	}
	if err != nil {
		return err
	}
	rep.Repaired = true
	rep.FoldersReindexed = rr.Folders
	rep.ContentRemoved = rr.ContentRemoved
	return nil
}

func applyFTSMaintenance(ctx context.Context, st *Store, rebuild, optimize bool, rep *MailboxMaintenanceReport) error {
	err := st.withExclusiveLock(func() error {
		if rebuild {
			// Recreate the virtual table first because DELETE FROM message_fts leaves
			// damaged FTS5 inverted-index tokens intact when shadow tables diverge.
			if rErr := recreateFTSTable(ctx, st.idxdb); rErr != nil {
				return rErr
			}
			if _, rErr := st.RebuildSearchIndex(ctx); rErr != nil {
				return rErr
			}
			rep.FTSRebuilt = true
			rep.FTSCorrupt = false
		}
		if optimize {
			if _, oErr := st.idxdb.ExecContext(ctx, `INSERT INTO message_fts(message_fts) VALUES('optimize')`); oErr != nil {
				return oErr
			}
			rep.FTSOptimized = true
		}
		return nil
	})
	if errors.Is(err, ErrMailboxBusy) {
		rep.Busy = true
		return nil
	}
	return err
}

func recreateFTSTable(ctx context.Context, db *sql.DB) (err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	if _, err := tx.ExecContext(ctx, `DROP TABLE IF EXISTS message_fts`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `CREATE VIRTUAL TABLE message_fts USING fts5(
		subject,
		sender,
		rcpt_to,
		rcpt_cc,
		rcpt_bcc,
		body,
		categories,
		att_names,
		att_text,
		tokenize='unicode61 remove_diacritics 2'
	)`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM fts_meta`); err != nil {
		return err
	}
	return tx.Commit()
}

func refreshPostMaintenanceFindings(dir string, opts SQLiteMaintenanceOptions, rep *MailboxMaintenanceReport) error {
	rep.Findings = []Finding{}
	rep.FTSCorrupt = false
	_, err := inspectMailboxForMaintenance(dir, opts, rep)
	return err
}

func checkpointMailboxWAL(dir, mode string, rep *MailboxMaintenanceReport) error {
	if mode == WALCheckpointOff {
		return nil
	}
	rep.WALBytesBefore = walFileSize(dir, objectsDBName) + walFileSize(dir, indexDBName)
	rep.WALChecked = true
	if mode == WALCheckpointTruncate {
		return checkpointMailboxTruncate(dir, rep)
	}
	for _, name := range []string{objectsDBName, indexDBName} {
		if err := checkpointOneWAL(filepath.Join(dir, name), WALCheckpointPassive, rep); err != nil {
			return err
		}
	}
	rep.WALBytesAfter = walFileSize(dir, objectsDBName) + walFileSize(dir, indexDBName)
	return nil
}

func checkpointMailboxTruncate(dir string, rep *MailboxMaintenanceReport) error {
	err := withMailboxExclusive(dir, func() error {
		for _, name := range []string{objectsDBName, indexDBName} {
			if cErr := checkpointOneWAL(filepath.Join(dir, name), WALCheckpointTruncate, rep); cErr != nil {
				return cErr
			}
		}
		return nil
	})
	if errors.Is(err, ErrMailboxBusy) {
		rep.Busy = true
		rep.WALBusy = true
		rep.WALBytesAfter = walFileSize(dir, objectsDBName) + walFileSize(dir, indexDBName)
		return nil
	}
	rep.WALBytesAfter = walFileSize(dir, objectsDBName) + walFileSize(dir, indexDBName)
	return err
}

func checkpointOneWAL(dbPath, mode string, rep *MailboxMaintenanceReport) error {
	db, err := sql.Open("sqlite", ftsCheckDSN(dbPath))
	if err != nil {
		return err
	}
	var cerr error
	defer closeInto(db, &cerr)
	var pragma string
	switch mode {
	case WALCheckpointTruncate:
		pragma = `PRAGMA wal_checkpoint(TRUNCATE)`
	default:
		pragma = `PRAGMA wal_checkpoint(PASSIVE)`
	}
	var busy, logFrames, checkpointed int
	if err := db.QueryRow(pragma).Scan(&busy, &logFrames, &checkpointed); err != nil {
		return fmt.Errorf("wal_checkpoint(%s) %s: %w", mode, filepath.Base(dbPath), err)
	}
	if busy != 0 {
		rep.WALBusy = true
	}
	rep.WALCheckpointed += checkpointed
	return nil
}

func walFileSize(dir, dbName string) int64 {
	info, err := os.Stat(filepath.Join(dir, dbName+"-wal"))
	if err != nil {
		return 0
	}
	return info.Size()
}

func closeCheckedStore(st *Store) {
	if st != nil {
		if err := st.Close(); err != nil {
			st.logStoreError("sqlite_maintenance.close", err)
		}
	}
}
