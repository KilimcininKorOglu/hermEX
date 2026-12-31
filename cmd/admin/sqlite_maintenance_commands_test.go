package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestSQLiteMaintenanceCLIFlags(t *testing.T) {
	def := directory.DefaultSQLiteMaintenanceSettings()
	assertValidSQLiteMaintSettingsFlags(t, def)
	assertSQLiteMaintRunAndInvalidFlags(t, def)
}

func assertValidSQLiteMaintSettingsFlags(t *testing.T, def directory.SQLiteMaintenanceSettings) {
	t.Helper()
	got, err := applySQLiteMaintSettingsFlags(def, []string{
		"--enabled=on", "--interval-minutes=180", "--wal-mode=truncate",
		"--auto-repair=on", "--auto-rebuild-fts=off", "--fts-optimize=on",
		"--check-content=off", "--retention-days=45",
	})
	if err != nil {
		t.Fatalf("applySQLiteMaintSettingsFlags: %v", err)
	}
	if !got.Enabled || got.IntervalMinutes != 180 || got.WALCheckpointMode != directory.SQLiteMaintWALTruncate {
		t.Fatalf("unexpected settings: %+v", got)
	}
	if !got.AutoRepair || got.AutoRebuildFTS || !got.FTSOptimize || got.CheckContentFiles || got.RetentionDays != 45 {
		t.Fatalf("unexpected toggles: %+v", got)
	}
}

func assertSQLiteMaintRunAndInvalidFlags(t *testing.T, def directory.SQLiteMaintenanceSettings) {
	t.Helper()
	if _, err := applySQLiteMaintSettingsFlags(def, []string{"--wal-mode=invalid"}); err == nil {
		t.Fatal("expected invalid wal mode error")
	}
	if _, _, err := parseSQLiteMaintRunFlags(def, []string{"--wal-mode=bogus"}); err == nil {
		t.Fatal("expected invalid run wal mode error")
	}
	target, opts, err := parseSQLiteMaintRunFlags(def, []string{"--email=alice@hermex.test", "--wal-mode=passive", "--auto-rebuild-fts=on"})
	if err != nil {
		t.Fatalf("parseSQLiteMaintRunFlags: %v", err)
	}
	if target != "alice@hermex.test" || opts.WALCheckpointMode != directory.SQLiteMaintWALPassive || !opts.AutoRebuildFTS {
		t.Fatalf("unexpected run flags: target=%q opts=%+v", target, opts)
	}
}
