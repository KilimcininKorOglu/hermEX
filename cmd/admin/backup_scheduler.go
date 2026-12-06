package main

import (
	"context"
	"database/sql"
	"io"
	"time"

	"hermex/internal/admin"
	"hermex/internal/backup"
	"hermex/internal/cluster"
	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
	"hermex/internal/podbridge"
)

type adminBackupExecutor struct {
	dir    *directory.SQLDirectory
	db     *sql.DB
	cfg    *config.Config
	router *cluster.Router
	bridge *podbridge.Client
}

func newAdminBackupExecutor(dir *directory.SQLDirectory, db *sql.DB, cfg *config.Config, router *cluster.Router, bridge *podbridge.Client) *adminBackupExecutor {
	return &adminBackupExecutor{dir: dir, db: db, cfg: cfg, router: router, bridge: bridge}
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

func runBackupScheduler(ctx context.Context, dir *directory.SQLDirectory, exec admin.BackupExecutor, logger *logging.Logger) {
	if n, err := dir.MarkStaleBackupRunsFailed(time.Now().UTC().Unix()); err != nil {
		logger.Warn(logging.Admin, "backup.stale_cleanup_failed", logging.Fields{"err": err.Error()})
	} else if n > 0 {
		logger.Warn(logging.Admin, "backup.stale_runs_recovered", logging.Fields{"count": n})
	}
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		runBackupScheduleTick(ctx, dir, exec, logger, time.Now().UTC())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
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
