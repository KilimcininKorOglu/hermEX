package directory

import (
	"testing"
	"time"
)

func TestBackupTargetAndPolicyLifecycle(t *testing.T) {
	d, _ := freshDirectory(t)
	d.SetKeySecret([]byte("unit-test-backup-secret-32-bytes"))

	tid, err := d.CreateBackupTarget(BackupTarget{
		Name:              "primary-s3",
		Kind:              "s3",
		Enabled:           true,
		S3Endpoint:        "https://s3.example.com",
		S3Region:          "eu-central-1",
		S3Bucket:          "hermex-backups",
		S3Prefix:          "/prod/",
		S3AccessKey:       "TESTACCESSKEY0000001",
		S3SecretKey:       "test-secret-key-example-value-0001",
		S3PathStyle:       true,
		S3SSE:             "AES256",
		EncryptEnabled:    true,
		EncryptPassphrase: "correct horse battery staple",
	})
	mustNoErr(t, "create backup target", err)

	gotT, ok, err := d.GetBackupTarget(tid)
	mustNoErr(t, "get backup target", err)
	wantEq(t, "target found", ok, true)
	wantEq(t, "prefix trimmed", gotT.S3Prefix, "prod")
	wantEq(t, "s3 access unwrapped", gotT.S3AccessKey, "TESTACCESSKEY0000001")
	wantEq(t, "s3 secret unwrapped", gotT.S3SecretKey, "test-secret-key-example-value-0001")
	wantEq(t, "encrypt pass unwrapped", gotT.EncryptPassphrase, "correct horse battery staple")
	wantEq(t, "s3 access set", gotT.S3AccessKeySet, true)

	// Empty secrets preserve stored values; ClearEncryptPassphrase clears passphrase only.
	gotT.S3SecretKey = ""
	gotT.EncryptPassphrase = ""
	gotT.ClearEncryptPassphrase = true
	gotT.EncryptEnabled = false
	updated, err := d.UpdateBackupTarget(gotT)
	mustNoErr(t, "update backup target", err)
	wantEq(t, "target updated", updated, true)

	reloaded, ok, err := d.GetBackupTarget(tid)
	mustNoErr(t, "reload target", err)
	wantEq(t, "reloaded found", ok, true)
	wantEq(t, "preserved s3 secret", reloaded.S3SecretKey, "test-secret-key-example-value-0001")
	wantEq(t, "cleared encrypt passphrase", reloaded.EncryptPassphraseSet, false)

	now := time.Now().Unix()
	mustNoErr(t, "update test status", d.UpdateBackupTargetTestStatus(tid, true, "", now))
	tested, _, err := d.GetBackupTarget(tid)
	mustNoErr(t, "get tested target", err)
	wantEq(t, "last test ok", tested.LastTestOK, true)

	pid, err := d.CreateBackupPolicy(BackupPolicy{
		Name:           "nightly-full",
		TargetID:       tid,
		Scope:          "full",
		IncludeLogs:    false,
		Compression:    "zstd",
		SchedulePreset: "daily",
		CronExpr:       "0 2 * * *",
		Timezone:       "Europe/Istanbul",
		RetentionMode:  "gfs",
		GFSDaily:       7,
		GFSWeekly:      4,
		GFSMonthly:     6,
		Enabled:        true,
		NextRunAt:      now + 3600,
		DrillMode:      "after_backup",
		DrillNextRunAt: now + 7200,
	})
	mustNoErr(t, "create backup policy", err)
	gotPol, polOK, err := d.GetBackupPolicy(pid)
	mustNoErr(t, "get backup policy", err)
	wantEq(t, "policy found", polOK, true)
	wantEq(t, "policy drill mode", gotPol.DrillMode, "after_backup")
	wantEq(t, "policy drill next run", gotPol.DrillNextRunAt, now+7200)

	// Target FK prevents deleting referenced target.
	if _, delErr := d.DeleteBackupTarget(tid); delErr == nil {
		t.Fatal("expected FK error deleting target still used by a policy")
	}

	runID, err := d.InsertBackupRun(BackupRun{
		PolicyID:    pid,
		PolicyName:  "nightly-full",
		TargetID:    tid,
		TargetName:  "primary-s3",
		Scope:       "full",
		TriggerKind: "manual",
		Status:      "running",
		Compression: "zstd",
		StartedAt:   now - 10,
	})
	mustNoErr(t, "insert backup run", err)
	mustNoErr(t, "finish backup run", d.FinishBackupRun(BackupRun{
		ID:         runID,
		Status:     "succeeded",
		ObjectKey:  "prod/nightly-full/20261206.tar.zst",
		SHA256:     "abc123",
		SizeBytes:  4096,
		FinishedAt: now,
	}))
	mustNoErr(t, "mark verified", d.MarkBackupRunVerified(runID, now, true, ""))

	drillID, err := d.InsertBackupRestoreDrill(BackupRestoreDrill{
		RunID: runID, PolicyID: pid, PolicyName: "nightly-full",
		TargetID: tid, TargetName: "primary-s3", Scope: "full",
		TriggerKind: "after_backup", Status: "running", StartedAt: now,
	})
	mustNoErr(t, "insert restore drill", err)
	mustNoErr(t, "finish restore drill", d.FinishBackupRestoreDrill(BackupRestoreDrill{
		ID: drillID, Status: "passed", DBChecked: true, DBTablesVerified: 12, DBRowsVerified: 340,
		MailboxesChecked: 2, MailboxesPassed: 2, FoldersChecked: 14, ItemsChecked: 30, CalendarItemsChecked: 3,
		DurationMs: 420, SummaryJSON: `{"ok":true}`, FinishedAt: now + 1,
	}))
	mustNoErr(t, "update policy drill state", d.UpdateBackupPolicyDrillState(pid, now+86400, now+1, "passed", ""))

	gotDrill, dOK, err := d.GetBackupRestoreDrill(drillID)
	mustNoErr(t, "get restore drill", err)
	wantEq(t, "drill found", dOK, true)
	wantEq(t, "drill status", gotDrill.Status, "passed")
	wantEq(t, "drill tables", gotDrill.DBTablesVerified, 12)
	wantEq(t, "drill calendar items", gotDrill.CalendarItemsChecked, 3)

	drills, err := d.ListBackupRestoreDrills(BackupDrillFilter{PolicyID: pid, Status: "passed", Limit: 10})
	mustNoErr(t, "list restore drills", err)
	wantEq(t, "drill list len", len(drills), 1)

	restID, err := d.InsertBackupItemRestore(BackupItemRestore{
		RunID: runID, SourceMailbox: "alice@example.com", TargetMailbox: "alice@example.com",
		RestoreMode: "items", DestinationMode: "recovery_folder", DestinationFolder: "Restored 2026-12-20",
		RequestedCount: 2, RestoredCount: 1, SkippedCount: 1, FailedCount: 0,
		Actor: "postmaster@example.com", Status: "succeeded", CreatedAt: now + 2,
	})
	mustNoErr(t, "insert item restore", err)
	wantEq(t, "item restore id > 0", restID > 0, true)
	rests, err := d.ListBackupItemRestores(BackupItemRestoreFilter{RunID: runID, TargetMailbox: "alice@example.com", Limit: 10})
	mustNoErr(t, "list item restores", err)
	wantEq(t, "item restore list len", len(rests), 1)

	stats, err := d.GetBackupStats()
	mustNoErr(t, "get backup stats", err)
	wantEq(t, "stats targets enabled", stats.TargetsEnabled, int64(1))
	wantEq(t, "stats policies enabled", stats.PoliciesEnabled, int64(1))
	wantEq(t, "stats last success size", stats.LastSuccessSizeBytes, int64(4096))
	wantEq(t, "stats last drill status", stats.LastDrillStatus, "passed")
	wantEq(t, "stats last drill duration", stats.LastDrillDurationMs, int64(420))

	delPol, err := d.DeleteBackupPolicy(pid)
	mustNoErr(t, "delete backup policy", err)
	wantEq(t, "policy deleted", delPol, true)

	delTgt, err := d.DeleteBackupTarget(tid)
	mustNoErr(t, "delete unreferenced target", err)
	wantEq(t, "target deleted", delTgt, true)
}

func TestBackupRunCrashRecoveryAndCounts(t *testing.T) {
	d, _ := freshDirectory(t)
	tid, err := d.CreateBackupTarget(BackupTarget{
		Name: "local-dst", Kind: "local", Enabled: true, LocalPath: "/var/backups/hermex",
	})
	mustNoErr(t, "create local target", err)
	pid, err := d.CreateBackupPolicy(BackupPolicy{
		Name: "hourly-db", TargetID: tid, Scope: "db", SchedulePreset: "hourly", CronExpr: "0 * * * *", Enabled: true,
	})
	mustNoErr(t, "create policy", err)

	now := time.Now().Unix()
	staleID, err := d.InsertBackupRun(BackupRun{
		PolicyID: pid, PolicyName: "hourly-db", TargetID: tid, TargetName: "local-dst",
		Scope: "db", TriggerKind: "scheduled", Status: "running", Compression: "gzip", StartedAt: now - 300,
	})
	mustNoErr(t, "insert stale running row", err)

	affected, err := d.MarkStaleBackupRunsFailed(now)
	mustNoErr(t, "mark stale failed", err)
	wantEq(t, "stale rows marked failed", affected, int64(1))

	staleRun, ok, err := d.GetBackupRun(staleID)
	mustNoErr(t, "get stale run", err)
	wantEq(t, "stale run found", ok, true)
	wantEq(t, "stale run status", staleRun.Status, "failed")

	failedCnt, err := d.CountFailedBackupRunsSince(now - 60)
	mustNoErr(t, "count recent failures", err)
	wantEq(t, "recent failed count", failedCnt, int64(1))

	staleDrillID, err := d.InsertBackupRestoreDrill(BackupRestoreDrill{
		RunID: staleID, PolicyID: pid, PolicyName: "hourly-db", TargetID: tid, TargetName: "local-dst",
		Scope: "db", TriggerKind: "scheduled", Status: "running", StartedAt: now - 200,
	})
	mustNoErr(t, "insert stale drill", err)
	drillAff, err := d.MarkStaleBackupDrillsFailed(now)
	mustNoErr(t, "mark stale drill failed", err)
	wantEq(t, "stale drill rows marked failed", drillAff, int64(1))
	staleDrill, dOK, err := d.GetBackupRestoreDrill(staleDrillID)
	mustNoErr(t, "get stale drill", err)
	wantEq(t, "stale drill found", dOK, true)
	wantEq(t, "stale drill status", staleDrill.Status, "failed")
	failedDrills, err := d.CountFailedBackupDrillsSince(now - 60)
	mustNoErr(t, "count recent drill failures", err)
	wantEq(t, "recent failed drill count", failedDrills, int64(1))
}
