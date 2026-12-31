package directory

import (
	"testing"
	"time"
)

func TestSQLiteMaintenanceSettingsAndValidation(t *testing.T) {
	d, db := freshDirectory(t)
	defer cleanTables(t, db)

	def, found, err := d.GetSQLiteMaintenanceSettings()
	mustNoErr(t, "default settings", err)
	wantEq(t, "default row absent", found, false)
	wantEq(t, "default enabled", def.Enabled, false)
	wantEq(t, "default interval", def.IntervalMinutes, DefSQLiteMaintIntervalMin)
	wantEq(t, "default wal mode", def.WALCheckpointMode, SQLiteMaintWALPassive)
	wantEq(t, "default retention", def.RetentionDays, DefSQLiteMaintRetentionDays)
	wantEq(t, "default check content", def.CheckContentFiles, true)

	assertInvalidSQLiteMaintSettings(t, d)

	in := SQLiteMaintenanceSettings{
		Enabled:           true,
		IntervalMinutes:   60,
		WALCheckpointMode: "TRUNCATE",
		AutoRepair:        true,
		AutoRebuildFTS:    true,
		FTSOptimize:       true,
		CheckContentFiles: false,
		RetentionDays:     14,
	}
	mustNoErr(t, "set valid settings", d.SetSQLiteMaintenanceSettings(in))
	got, found, err := d.GetSQLiteMaintenanceSettings()
	mustNoErr(t, "get saved settings", err)
	wantEq(t, "saved row found", found, true)
	wantEq(t, "saved enabled", got.Enabled, true)
	wantEq(t, "saved interval", got.IntervalMinutes, 60)
	wantEq(t, "saved wal mode normalized", got.WALCheckpointMode, SQLiteMaintWALTruncate)
	wantEq(t, "saved auto repair", got.AutoRepair, true)
	wantEq(t, "saved auto rebuild fts", got.AutoRebuildFTS, true)
	wantEq(t, "saved fts optimize", got.FTSOptimize, true)
	wantEq(t, "saved check content", got.CheckContentFiles, false)
	wantEq(t, "saved retention", got.RetentionDays, 14)
}

func assertInvalidSQLiteMaintSettings(t *testing.T, d *SQLDirectory) {
	t.Helper()
	cases := []SQLiteMaintenanceSettings{
		{IntervalMinutes: 5, WALCheckpointMode: "passive", RetentionDays: 30},
		{IntervalMinutes: 60, WALCheckpointMode: "full", RetentionDays: 30},
		{IntervalMinutes: 60, WALCheckpointMode: "passive", RetentionDays: 500},
	}
	for _, bad := range cases {
		wantErr(t, "invalid settings refused", d.SetSQLiteMaintenanceSettings(bad))
	}
	_, found, err := d.GetSQLiteMaintenanceSettings()
	mustNoErr(t, "settings remain absent after refusal", err)
	wantEq(t, "settings row still absent", found, false)
}

func TestSQLiteMaintenanceRunsLifecycleAndPrune(t *testing.T) {
	d, db := freshDirectory(t)
	defer cleanTables(t, db)

	empty, err := d.ListSQLiteMaintenanceRuns(SQLiteMaintenanceRunFilter{})
	mustNoErr(t, "list empty runs", err)
	if empty == nil || len(empty) != 0 {
		t.Fatalf("empty runs = %#v, want non-nil empty slice", empty)
	}
	assertInvalidSQLiteMaintRunRefused(t, d)

	now := time.Now().UnixMilli()
	oldID, err := d.CreateSQLiteMaintenanceRun(SQLiteMaintenanceRun{
		NodeID: 0, TriggerKind: SQLiteMaintTriggerScheduled, Status: SQLiteMaintStatusOK,
		MailboxesChecked: 2, MailboxesHealthy: 2, WALCheckpoints: 2,
		StartedAt: now - 10_000, FinishedAt: now - 86_400_000*40,
	})
	mustNoErr(t, "create old run", err)
	newID, err := d.CreateSQLiteMaintenanceRun(SQLiteMaintenanceRun{
		NodeID: 1, TriggerKind: SQLiteMaintTriggerManual, Status: SQLiteMaintStatusFindings,
		TargetEmail: "Alice@Hermex.Test", MailboxesChecked: 1, MailboxesWithIssues: 1,
		FindingsJSON: `[{"kind":"corrupt-fts-index"}]`, Actor: "ops",
		StartedAt: now - 500, FinishedAt: now,
	})
	mustNoErr(t, "create new run", err)
	assertSQLiteMaintRunQueries(t, d, oldID, newID, now)
}

func assertInvalidSQLiteMaintRunRefused(t *testing.T, d *SQLDirectory) {
	t.Helper()
	if _, err := d.CreateSQLiteMaintenanceRun(SQLiteMaintenanceRun{
		TriggerKind: "bogus", Status: SQLiteMaintStatusOK,
	}); err == nil {
		t.Fatal("expected bogus trigger_kind error")
	}
	if _, err := d.CreateSQLiteMaintenanceRun(SQLiteMaintenanceRun{
		TriggerKind: SQLiteMaintTriggerManual, Status: "bogus",
	}); err == nil {
		t.Fatal("expected bogus status error")
	}
}

func assertSQLiteMaintRunQueries(t *testing.T, d *SQLDirectory, oldID, newID, now int64) {
	t.Helper()
	got, found, err := d.GetSQLiteMaintenanceRun(newID)
	mustNoErr(t, "get run", err)
	wantEq(t, "run found", found, true)
	wantEq(t, "target lowercased", got.TargetEmail, "alice@hermex.test")

	node1 := 1
	only1, err := d.ListSQLiteMaintenanceRuns(SQLiteMaintenanceRunFilter{NodeID: &node1})
	mustNoErr(t, "filter node 1", err)
	wantEq(t, "node 1 count", len(only1), 1)
	wantEq(t, "node 1 id", only1[0].ID, newID)

	pruned, err := d.PruneSQLiteMaintenanceRuns(now - 86_400_000*30)
	mustNoErr(t, "prune old runs", err)
	wantEq(t, "pruned count", pruned, int64(1))

	_, foundOld, err := d.GetSQLiteMaintenanceRun(oldID)
	mustNoErr(t, "get pruned run", err)
	wantEq(t, "old run gone", foundOld, false)

	del, err := d.DeleteSQLiteMaintenanceRun(newID)
	mustNoErr(t, "delete run", err)
	wantEq(t, "deleted true", del, true)
}
