package main

import (
	"context"
	"log"
	"strconv"
	"strings"
	"time"

	"hermex/internal/admin"
	"hermex/internal/directory"
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
	"hermex/internal/objectstore"
)

var sqliteMaintenanceCommands = []command{
	{
		name: "sqlite-maintenance-settings",
		note: "print scheduled objectstore SQLite integrity_check and WAL maintenance settings",
		run:  runGetSQLiteMaintSettings,
	},
	{
		name:    "set-sqlite-maintenance-settings",
		args:    "[--enabled=on|off] [--interval-minutes=N] [--wal-mode=off|passive|truncate] [--auto-repair=on|off] [--auto-rebuild-fts=on|off] [--fts-optimize=on|off] [--check-content=on|off] [--retention-days=N]",
		note:    "update scheduled objectstore SQLite integrity_check and WAL maintenance settings",
		minArgs: 1, maxArgs: 9,
		run: runSetSQLiteMaintSettings,
	},
	{
		name:    "run-sqlite-maintenance",
		args:    "[--email=<addr>] [--wal-mode=off|passive|truncate] [--auto-repair=on|off] [--auto-rebuild-fts=on|off] [--fts-optimize=on|off] [--check-content=on|off]",
		note:    "run objectstore SQLite integrity_check, FTS5 verification, and WAL checkpoint across cluster pods or one mailbox",
		minArgs: 1, maxArgs: 7,
		run: runCLISQLiteMaintenance,
	},
	{
		name:    "list-sqlite-maintenance-runs",
		args:    "[--node-id=<id>] [--status=ok|findings|error] [--limit=N]",
		note:    "list objectstore SQLite maintenance run reports",
		minArgs: 1, maxArgs: 4,
		run: runListSQLiteMaintRuns,
	},
	{
		name:    "show-sqlite-maintenance-run",
		args:    "<id>",
		note:    "print one objectstore SQLite maintenance run report by ID",
		minArgs: 2, maxArgs: 2,
		run: runShowSQLiteMaintRun,
	},
	{
		name:    "delete-sqlite-maintenance-run",
		args:    "<id>",
		note:    "delete one objectstore SQLite maintenance run report by ID",
		minArgs: 2, maxArgs: 2,
		run: runDeleteSQLiteMaintRun,
	},
}

func init() {
	commands = append(commands, sqliteMaintenanceCommands...)
}

func runGetSQLiteMaintSettings(c *cmdContext) {
	cfg, _, err := c.dir.GetSQLiteMaintenanceSettings()
	if err != nil {
		log.Fatalf("hermex-admin: sqlite-maintenance-settings: %v", err)
	}
	printCLIJSON(cfg)
}

func runSetSQLiteMaintSettings(c *cmdContext) {
	cfg, _, err := c.dir.GetSQLiteMaintenanceSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-sqlite-maintenance-settings: %v", err)
	}
	updated, err := applySQLiteMaintSettingsFlags(cfg, c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: set-sqlite-maintenance-settings: %v", err)
	}
	if err := c.dir.SetSQLiteMaintenanceSettings(updated); err != nil {
		log.Fatalf("hermex-admin: set-sqlite-maintenance-settings: %v", err)
	}
	saved, _, err := c.dir.GetSQLiteMaintenanceSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-sqlite-maintenance-settings: %v", err)
	}
	printCLIJSON(saved)
}

func applySQLiteMaintSettingsFlags(cfg directory.SQLiteMaintenanceSettings, args []string) (directory.SQLiteMaintenanceSettings, error) {
	fs := newCLIFlagSet("set-sqlite-maintenance-settings")
	enabled := fs.String("enabled", "", "on|off")
	interval := fs.Int("interval-minutes", cfg.IntervalMinutes, "check interval in minutes (15..10080)")
	walMode := fs.String("wal-mode", cfg.WALCheckpointMode, "off|passive|truncate")
	autoRepair := fs.String("auto-repair", "", "on|off")
	autoRebuildFTS := fs.String("auto-rebuild-fts", "", "on|off")
	ftsOpt := fs.String("fts-optimize", "", "on|off")
	checkContent := fs.String("check-content", "", "on|off")
	retention := fs.Int("retention-days", cfg.RetentionDays, "run history retention in days (1..365)")
	if err := fs.Parse(args); err != nil {
		return cfg, err
	}
	cfg.IntervalMinutes = *interval
	cfg.WALCheckpointMode = *walMode
	cfg.RetentionDays = *retention
	if err := applyCLIBoolPairs([]cliBoolFlag{
		{dst: &cfg.Enabled, raw: *enabled},
		{dst: &cfg.AutoRepair, raw: *autoRepair},
		{dst: &cfg.AutoRebuildFTS, raw: *autoRebuildFTS},
		{dst: &cfg.FTSOptimize, raw: *ftsOpt},
		{dst: &cfg.CheckContentFiles, raw: *checkContent},
	}); err != nil {
		return cfg, err
	}
	return directory.NormalizeAndValidateSQLiteMaintenanceSettings(cfg)
}

type cliBoolFlag struct {
	dst *bool
	raw string
}

func applyCLIBoolPairs(pairs []cliBoolFlag) error {
	for _, p := range pairs {
		if strings.TrimSpace(p.raw) == "" {
			continue
		}
		b, err := parseOnOffFlag(p.raw)
		if err != nil {
			return err
		}
		*p.dst = *b
	}
	return nil
}

func runCLISQLiteMaintenance(c *cmdContext) {
	base, _, err := c.dir.GetSQLiteMaintenanceSettings()
	if err != nil {
		log.Fatalf("hermex-admin: run-sqlite-maintenance: %v", err)
	}
	target, opts, err := parseSQLiteMaintRunFlags(base, c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: run-sqlite-maintenance: %v", err)
	}
	srv := admin.NewServer(c.dir, c.cfg, cliAdminFallbackSecret(c.cfg.AdminSecret, "run-sqlite-maintenance"))
	srv.SetNodeID(c.cfg.NodeIDValue())
	srv.SetBridge(c.bridge)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	runs, err := srv.RunSQLiteMaintenance(ctx, directory.SQLiteMaintTriggerManual, "cli", target, opts)
	if err != nil {
		log.Fatalf("hermex-admin: run-sqlite-maintenance: %v", err)
	}
	printCLIJSON(map[string]any{"runs": runs})
}

func parseSQLiteMaintRunFlags(base directory.SQLiteMaintenanceSettings, args []string) (string, objectstore.SQLiteMaintenanceOptions, error) {
	opts := admin.SQLiteMaintOptsFromSettings(base)
	fs := newCLIFlagSet("run-sqlite-maintenance")
	email := fs.String("email", "", "optional single mailbox address")
	walMode := fs.String("wal-mode", opts.WALCheckpointMode, "off|passive|truncate")
	autoRepair := fs.String("auto-repair", "", "on|off")
	autoRebuildFTS := fs.String("auto-rebuild-fts", "", "on|off")
	ftsOpt := fs.String("fts-optimize", "", "on|off")
	checkContent := fs.String("check-content", "", "on|off")
	if err := fs.Parse(args); err != nil {
		return "", opts, err
	}
	mode := strings.ToLower(strings.TrimSpace(*walMode))
	if !directory.ValidSQLiteWALMode(mode) {
		return "", opts, directory.ErrInvalidSQLiteMaintenanceSettings
	}
	opts.WALCheckpointMode = mode
	if err := applyCLIBoolPairs([]cliBoolFlag{
		{dst: &opts.AutoRepair, raw: *autoRepair},
		{dst: &opts.AutoRebuildFTS, raw: *autoRebuildFTS},
		{dst: &opts.FTSOptimize, raw: *ftsOpt},
		{dst: &opts.CheckContent, raw: *checkContent},
	}); err != nil {
		return "", opts, err
	}
	return strings.TrimSpace(*email), opts, nil
}

func runListSQLiteMaintRuns(c *cmdContext) {
	fs := newCLIFlagSet("list-sqlite-maintenance-runs")
	rawNode := fs.String("node-id", "", "optional pod node id")
	status := fs.String("status", "", "ok|findings|error")
	limit := fs.Int("limit", 50, "maximum rows (1..500)")
	if err := fs.Parse(c.args[1:]); err != nil {
		log.Fatalf("hermex-admin: list-sqlite-maintenance-runs: %v", err)
	}
	flt := directory.SQLiteMaintenanceRunFilter{Status: strings.TrimSpace(*status), Limit: *limit}
	if s := strings.TrimSpace(*rawNode); s != "" {
		nid, err := strconv.Atoi(s)
		if err != nil || nid < 0 {
			log.Fatalf("hermex-admin: list-sqlite-maintenance-runs: invalid --node-id %q", s)
		}
		flt.NodeID = &nid
	}
	runs, err := c.dir.ListSQLiteMaintenanceRuns(flt)
	if err != nil {
		log.Fatalf("hermex-admin: list-sqlite-maintenance-runs: %v", err)
	}
	if runs == nil {
		runs = []directory.SQLiteMaintenanceRun{}
	}
	printCLIJSON(map[string]any{"runs": runs})
}

func runShowSQLiteMaintRun(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: show-sqlite-maintenance-run: invalid id %q", c.args[1])
	}
	run, found, err := c.dir.GetSQLiteMaintenanceRun(id)
	if err != nil {
		log.Fatalf("hermex-admin: show-sqlite-maintenance-run: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: show-sqlite-maintenance-run: run %d not found", id)
	}
	printCLIJSON(run)
}

func runDeleteSQLiteMaintRun(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: delete-sqlite-maintenance-run: invalid id %q", c.args[1])
	}
	deleted, err := c.dir.DeleteSQLiteMaintenanceRun(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-sqlite-maintenance-run: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-sqlite-maintenance-run: run %d not found", id)
	}
	printCLIJSON(map[string]any{"deleted": true, "id": id})
}

func runSQLiteMaintenanceWorker(ctx context.Context, srv *admin.Server, dir *directory.SQLDirectory, nodeID int, logger *logging.Logger) {
	lockName := directory.NodeLockName(directory.LockSQLiteMaintenance, nodeID)
	var lastRun time.Time
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			runSQLiteMaintenancePass(ctx, srv, dir, lockName, &lastRun, logger)
		}
	}
}

func runSQLiteMaintenancePass(ctx context.Context, srv *admin.Server, dir *directory.SQLDirectory, lockName string, lastRun *time.Time, logger *logging.Logger) {
	cfg, _, err := dir.GetSQLiteMaintenanceSettings()
	if err != nil || !cfg.Enabled {
		return
	}
	if !lastRun.IsZero() && time.Since(*lastRun) < time.Duration(cfg.IntervalMinutes)*time.Minute {
		return
	}
	release, ok, lockErr := dir.TryLock(ctx, lockName)
	if lockErr != nil || !ok {
		return
	}
	defer release()
	*lastRun = time.Now()
	if err := lifecycle.Contain(func() error {
		_, rErr := srv.RunLocalSQLiteMaintenance(ctx, directory.SQLiteMaintTriggerScheduled, "scheduler", admin.SQLiteMaintOptsFromSettings(cfg))
		if rErr != nil {
			return rErr
		}
		cutoff := time.Now().Add(-time.Duration(cfg.RetentionDays) * 24 * time.Hour).UnixMilli()
		_, pErr := dir.PruneSQLiteMaintenanceRuns(cutoff)
		return pErr
	}); err != nil && logger != nil {
		logger.Warn(logging.Admin, "sqlite_maintenance.worker_failed", logging.Fields{"err": err.Error()})
	}
}
