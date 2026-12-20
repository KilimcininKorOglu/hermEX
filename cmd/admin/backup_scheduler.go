package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"hermex/internal/admin"
	"hermex/internal/backup"
	"hermex/internal/cluster"
	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
)

type adminBackupExecutor struct {
	dir    *directory.SQLDirectory
	db     *sql.DB
	cfg    *config.Config
	router *cluster.Router
	bridge *podbridge.Client
	store  admin.MailboxStore
}

func newAdminBackupExecutor(dir *directory.SQLDirectory, db *sql.DB, cfg *config.Config, router *cluster.Router, bridge *podbridge.Client, store admin.MailboxStore) *adminBackupExecutor {
	return &adminBackupExecutor{dir: dir, db: db, cfg: cfg, router: router, bridge: bridge, store: store}
}

func (e *adminBackupExecutor) runner() *backup.Runner {
	dbName := "email"
	if conn, err := dsnToDumpConn(e.cfg.DatabaseDSN); err == nil && conn.DBName != "" {
		dbName = conn.DBName
	}
	return backup.NewRunner(backup.RunnerDeps{
		Dir:         e.dir,
		Database:    e.db,
		DBName:      dbName,
		DumpCommand: e.dumpDatabaseStream,
		StageMail:   e.stageAllMail,
	})
}

func (e *adminBackupExecutor) dumpDatabaseStream(ctx context.Context, dbName string, includeLogs bool, out io.Writer) error {
	if bin, err := findDumpBinary(); err == nil {
		conn, cErr := dsnToDumpConn(e.cfg.DatabaseDSN)
		if cErr == nil {
			return runExternalDumpToWriter(conn, bin, includeLogs, out, e.db)
		}
	}
	return backup.DumpDatabaseSQL(ctx, e.db, dbName, includeLogs, out)
}

func runExternalDumpToWriter(conn dumpConn, bin string, includeLogs bool, out io.Writer, db *sql.DB) error {
	hasLogs, err := hasSystemLogsTable(db)
	if err != nil {
		return err
	}
	base := baseDumpArgs(conn)
	env := childEnvWithPassword(nil, conn.Passwd)
	runner := execDumpRunner(bin)
	for _, inv := range buildDumpInvocations(conn.DBName, includeLogs, hasLogs) {
		args := append(append([]string(nil), base...), inv...)
		if err := runner(args, env, out); err != nil {
			return err
		}
	}
	return nil
}

func (e *adminBackupExecutor) stageAllMail(ctx context.Context, destDir string) error {
	m := clusterMaint{dir: e.dir, cfg: e.cfg, router: e.router, bridge: e.bridge}
	_, _, _, _, _, err := m.backupMail(ctx, "all", destDir)
	return err
}

func (e *adminBackupExecutor) RunPolicy(ctx context.Context, policyID int64, triggerKind string) (directory.BackupRun, error) {
	return e.runner().RunPolicy(ctx, policyID, triggerKind, time.Now().UTC())
}

func (e *adminBackupExecutor) VerifyRun(ctx context.Context, runID int64) (bool, string, error) {
	return e.runner().VerifyRun(ctx, runID, time.Now().UTC())
}

func (e *adminBackupExecutor) RunRestoreDrill(ctx context.Context, runID int64, triggerKind string) (directory.BackupRestoreDrill, error) {
	return e.runner().RunRestoreDrill(ctx, runID, triggerKind, time.Now().UTC())
}

func (e *adminBackupExecutor) InspectRunMailboxes(ctx context.Context, runID int64) ([]backup.BackupMailboxEntry, error) {
	return e.runner().InspectRunMailboxes(ctx, runID)
}

func (e *adminBackupExecutor) BrowseRunMailbox(ctx context.Context, runID int64, mailbox string, folderID int64, kind, query string, limit int) (backup.BackupBrowseResult, error) {
	maildir, ok := e.dir.Resolve(mailbox)
	if !ok {
		maildir = ""
	}
	return e.runner().BrowseRunMailbox(ctx, runID, mailbox, maildir, folderID, kind, query, limit)
}

func (e *adminBackupExecutor) RestoreRunItems(ctx context.Context, runID int64, actor string, req admin.BackupItemRestoreRequest) (directory.BackupItemRestore, error) {
	targetAddr := strings.TrimSpace(req.TargetMailbox)
	if targetAddr == "" {
		targetAddr = strings.TrimSpace(req.SourceMailbox)
	}
	targetMaildir, ok := e.dir.Resolve(targetAddr)
	if !ok {
		return directory.BackupItemRestore{}, fmt.Errorf("target mailbox %q not found", targetAddr)
	}
	srcMaildir, srcOK := e.dir.Resolve(req.SourceMailbox)
	if !srcOK {
		srcMaildir = ""
	}
	extractReq := backup.ItemExtractRequest{
		SourceMailbox:     req.SourceMailbox,
		SourceMaildir:     srcMaildir,
		Mode:              req.Mode,
		FolderID:          req.FolderID,
		IncludeSubfolders: req.IncludeSubfolders,
		MessageIDs:        req.MessageIDs,
	}
	bundle, err := e.runner().ExtractRunRestoreBundle(ctx, runID, extractReq)
	if err != nil {
		return e.recordFailedItemRestore(runID, actor, req, targetAddr, err), err
	}
	return e.importAndRecordRestore(runID, actor, req, targetAddr, targetMaildir, bundle)
}

func (e *adminBackupExecutor) importAndRecordRestore(runID int64, actor string, req admin.BackupItemRestoreRequest, targetAddr, targetMaildir string, bundle objectstore.ItemRestoreBundle) (directory.BackupItemRestore, error) {
	if e.store == nil {
		err := errors.New("mailbox store unavailable")
		return e.recordFailedItemRestore(runID, actor, req, targetAddr, err), err
	}
	skipDup := false
	if req.SkipDuplicates != nil {
		skipDup = *req.SkipDuplicates
	}
	out, err := e.store.ImportRestoreBundle(targetMaildir, bundle, objectstore.ItemRestoreOptions{
		DestinationMode:   req.DestinationMode,
		DestinationFolder: req.DestinationFolder,
		SkipDuplicates:    skipDup,
	})
	rec := buildItemRestoreRecord(runID, actor, req, targetAddr, out, err)
	if id, iErr := e.dir.InsertBackupItemRestore(rec); iErr == nil {
		rec.ID = id
	}
	return rec, err
}

func buildItemRestoreRecord(runID int64, actor string, req admin.BackupItemRestoreRequest, targetAddr string, out objectstore.ItemRestoreOutcome, opErr error) directory.BackupItemRestore {
	status := "succeeded"
	errMsg := ""
	if opErr != nil {
		status = "failed"
		errMsg = opErr.Error()
	} else if out.FailedCount > 0 && out.RestoredCount == 0 {
		status = "failed"
		errMsg = strings.Join(out.Errors, "; ")
	} else if out.FailedCount > 0 {
		status = "partial"
		errMsg = strings.Join(out.Errors, "; ")
	}
	return directory.BackupItemRestore{
		RunID:             runID,
		SourceMailbox:     req.SourceMailbox,
		TargetMailbox:     targetAddr,
		RestoreMode:       req.Mode,
		DestinationMode:   req.DestinationMode,
		DestinationFolder: out.DestinationFolder,
		RequestedCount:    out.RequestedCount,
		RestoredCount:     out.RestoredCount,
		SkippedCount:      out.SkippedCount,
		FailedCount:       out.FailedCount,
		Actor:             actor,
		Status:            status,
		ErrorMessage:      errMsg,
		CreatedAt:         time.Now().UTC().Unix(),
	}
}

func (e *adminBackupExecutor) recordFailedItemRestore(runID int64, actor string, req admin.BackupItemRestoreRequest, targetAddr string, err error) directory.BackupItemRestore {
	rec := directory.BackupItemRestore{
		RunID:             runID,
		SourceMailbox:     req.SourceMailbox,
		TargetMailbox:     targetAddr,
		RestoreMode:       req.Mode,
		DestinationMode:   req.DestinationMode,
		DestinationFolder: req.DestinationFolder,
		Actor:             actor,
		Status:            "failed",
		ErrorMessage:      err.Error(),
		CreatedAt:         time.Now().UTC().Unix(),
	}
	if id, iErr := e.dir.InsertBackupItemRestore(rec); iErr == nil {
		rec.ID = id
	}
	return rec
}

func runBackupScheduler(ctx context.Context, dir *directory.SQLDirectory, exec admin.BackupExecutor, logger *logging.Logger) {
	if n, err := dir.MarkStaleBackupRunsFailed(time.Now().UTC().Unix()); err != nil {
		logger.Warn(logging.Admin, "backup.stale_cleanup_failed", logging.Fields{"err": err.Error()})
	} else if n > 0 {
		logger.Warn(logging.Admin, "backup.stale_runs_recovered", logging.Fields{"count": n})
	}
	if n, err := dir.MarkStaleBackupDrillsFailed(time.Now().UTC().Unix()); err != nil {
		logger.Warn(logging.Admin, "backup.stale_drill_cleanup_failed", logging.Fields{"err": err.Error()})
	} else if n > 0 {
		logger.Warn(logging.Admin, "backup.stale_drills_recovered", logging.Fields{"count": n})
	}
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		runBackupScheduleTick(ctx, dir, exec, logger, time.Now().UTC())
		runBackupDrillScheduleTick(ctx, dir, exec, logger, time.Now().UTC())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func runBackupDrillScheduleTick(ctx context.Context, dir *directory.SQLDirectory, exec admin.BackupExecutor, logger *logging.Logger, now time.Time) {
	release, ok, err := dir.TryLock(ctx, directory.LockBackupDrill)
	if err != nil || !ok {
		return
	}
	defer release()
	policies, err := dir.ListBackupPolicies()
	if err != nil {
		return
	}
	for _, pol := range policies {
		if ctx.Err() != nil {
			return
		}
		runDueDrillIfReady(ctx, dir, pol, exec, logger, now)
	}
}

func runDueDrillIfReady(ctx context.Context, dir *directory.SQLDirectory, pol directory.BackupPolicy, exec admin.BackupExecutor, logger *logging.Logger, now time.Time) {
	if !pol.Enabled || (pol.DrillMode != backup.DrillWeekly && pol.DrillMode != backup.DrillMonthly) {
		return
	}
	if pol.DrillNextRunAt <= 0 || pol.DrillNextRunAt > now.Unix() {
		return
	}
	runs, err := dir.ListBackupRuns(directory.BackupRunFilter{PolicyID: pol.ID, Status: "succeeded", Limit: 1})
	if err != nil || len(runs) == 0 {
		return
	}
	if err := lifecycle.Contain(func() error {
		_, dErr := exec.RunRestoreDrill(ctx, runs[0].ID, "scheduled")
		return dErr
	}); err != nil && logger != nil {
		logger.Warn(logging.Admin, "backup.scheduled_drill_failed", logging.Fields{"policy": pol.Name, "err": err.Error()})
	}
}

func runBackupScheduleTick(ctx context.Context, dir *directory.SQLDirectory, exec admin.BackupExecutor, logger *logging.Logger, now time.Time) {
	release, ok, err := dir.TryLock(ctx, directory.LockBackupScheduler)
	if err != nil {
		logger.Warn(logging.Admin, "backup.scheduler_lock_failed", logging.Fields{"err": err.Error()})
		return
	}
	if !ok {
		return
	}
	defer release()

	policies, err := dir.ListBackupPolicies()
	if err != nil {
		logger.Warn(logging.Admin, "backup.list_policies_failed", logging.Fields{"err": err.Error()})
		return
	}
	for _, pol := range policies {
		if ctx.Err() != nil {
			return
		}
		runDuePolicyIfReady(ctx, pol, exec, logger, now)
	}
}

func runDuePolicyIfReady(ctx context.Context, pol directory.BackupPolicy, exec admin.BackupExecutor, logger *logging.Logger, now time.Time) {
	if !pol.Enabled || pol.NextRunAt <= 0 || pol.NextRunAt > now.Unix() {
		return
	}
	if err := lifecycle.Contain(func() error {
		_, rErr := exec.RunPolicy(ctx, pol.ID, "scheduled")
		return rErr
	}); err != nil {
		logger.Warn(logging.Admin, "backup.scheduled_run_failed", logging.Fields{"policy": pol.Name, "err": err.Error()})
	}
}
