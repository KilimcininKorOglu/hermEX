package backup

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
)

const validTestSQLDump = `
-- sample dump
CREATE TABLE ` + "`schema_migrations`" + ` (version INT PRIMARY KEY);
CREATE TABLE ` + "`domains`" + ` (id INT PRIMARY KEY, name VARCHAR(64));
CREATE TABLE ` + "`users`" + ` (id INT PRIMARY KEY, username VARCHAR(64));
INSERT INTO ` + "`schema_migrations`" + ` VALUES (1), (2);
INSERT INTO ` + "`domains`" + ` VALUES (1, 'example.com');
INSERT INTO ` + "`users`" + ` VALUES (1, 'alice@example.com'), (2, 'bob@example.com');
`

func seedMailboxForBackupTest(t *testing.T, dir, subject, msgID string) (int64, int64) {
	t.Helper()
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatalf("open mailbox %s: %v", dir, err)
	}
	raw := "From: sender@example.com\r\nTo: alice@example.com\r\nSubject: " + subject + "\r\nMessage-ID: " + msgID + "\r\n\r\nDrill body text\r\n"
	info, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte(raw), time.Date(2026, 12, 5, 8, 0, 0, 0, time.UTC), objectstore.FlagSeen)
	if err != nil {
		t.Fatalf("append msg: %v", err)
	}
	ids, err := st.GetNamedPropIDs(true, []mapi.PropertyName{mapi.NameAppointmentStartWhole, mapi.NameAppointmentLocation})
	if err != nil || len(ids) != 2 {
		t.Fatalf("named props: %v", err)
	}
	calID, err := st.CreateMessage(int64(mapi.PrivateFIDCalendar), &oxcmail.Message{
		Props: mapi.PropertyValues{
			{Tag: mapi.PrMessageClass, Value: "IPM.Appointment"},
			{Tag: mapi.PrSubject, Value: "Standup"},
			{Tag: mapi.MakeTag(ids[0], mapi.PtSysTime), Value: mapi.UnixToNTTime(time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC))},
			{Tag: mapi.MakeTag(ids[1], mapi.PtUnicode), Value: "HQ"},
		},
	})
	if err != nil {
		t.Fatalf("create cal: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close mailbox: %v", err)
	}
	return info.ID, calID
}

func snapshotMailboxIntoStage(t *testing.T, srcMaildir, stageMaildir string) {
	t.Helper()
	st, err := objectstore.OpenExisting(srcMaildir)
	if err != nil {
		t.Fatalf("open existing: %v", err)
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			t.Errorf("close: %v", cErr)
		}
	}()
	if err := st.Backup(stageMaildir); err != nil {
		t.Fatalf("backup mailbox: %v", err)
	}
}

func TestVerifySQLDumpIsolated(t *testing.T) {
	dir := t.TempDir()
	okPath := filepath.Join(dir, "ok.sql")
	if err := os.WriteFile(okPath, []byte(validTestSQLDump), 0o600); err != nil {
		t.Fatal(err)
	}
	tables, rows, err := VerifySQLDumpIsolated(okPath)
	if err != nil || tables != 3 || rows != 5 {
		t.Fatalf("VerifySQLDumpIsolated ok: tables=%d rows=%d err=%v", tables, rows, err)
	}

	badCases := map[string]string{
		"trunc.sql":   "CREATE TABLE `domains` (id INT);\nINSERT INTO `domains` VALUES (1, 'unclosed",
		"missing.sql": "CREATE TABLE `other` (id INT);\n",
		"trail.sql":   validTestSQLDump + "SELECT 1",
	}
	for name, content := range badCases {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := VerifySQLDumpIsolated(p); err == nil {
			t.Fatalf("expected error for corrupt sql dump %s", name)
		}
	}
}

func TestDrillAfterBackupAndManualFailureOnCorruptMailbox(t *testing.T) {
	fake, runner, mailSrc := setupDrillRunner(t, validTestSQLDump)
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

	run, err := runner.RunPolicy(context.Background(), 1, "manual", now)
	if err != nil || run.Status != "succeeded" {
		t.Fatalf("RunPolicy: %+v err=%v", run, err)
	}
	if len(fake.drills) != 1 {
		t.Fatalf("expected 1 automatic after_backup drill, got %d", len(fake.drills))
	}
	dr := fake.drills[1]
	if dr.Status != "passed" || dr.DBTablesVerified != 3 || dr.DBRowsVerified != 5 || dr.MailboxesPassed != 1 || dr.CalendarItemsChecked != 1 {
		t.Fatalf("unexpected drill result: %+v", dr)
	}
	if fake.policies[1].DrillLastStatus != "passed" {
		t.Fatalf("policy DrillLastStatus = %q, want passed", fake.policies[1].DrillLastStatus)
	}

	verifyCorruptMailboxDrillFails(t, fake, mailSrc, now)
	verifyDrillModeHelpers(t, now)
}

func setupDrillRunner(t *testing.T, sqlDump string) (*fakeBackupDir, *Runner, string) {
	t.Helper()
	fake := newFakeBackupDir()
	dst := t.TempDir()
	mailSrc := filepath.Join(t.TempDir(), "src", "user", "example.com", "alice")
	seedMailboxForBackupTest(t, mailSrc, "Quarterly", "<q1@example.com>")
	fake.targets[1] = directory.BackupTarget{
		ID: 1, Name: "drill-local", Kind: "local", Enabled: true, LocalPath: dst,
		EncryptEnabled: true, EncryptPassphrase: "drill-passphrase-123",
	}
	fake.policies[1] = directory.BackupPolicy{
		ID: 1, Name: "Full Drill Policy", TargetID: 1, Scope: ScopeFull,
		Compression: CompressZstd, SchedulePreset: PresetDaily, Timezone: "UTC",
		RetentionMode: RetentionCountDays, RetainCount: 5, RetainDays: 30, Enabled: true,
		DrillMode: DrillAfterBackup,
	}
	runner := NewRunner(RunnerDeps{
		Dir: fake,
		DumpCommand: func(_ context.Context, _ string, _ bool, w io.Writer) error {
			_, err := w.Write([]byte(sqlDump))
			return err
		},
		StageMail: func(_ context.Context, dest string) error {
			snapshotMailboxIntoStage(t, mailSrc, filepath.Join(dest, "user", "example.com", "alice"))
			return nil
		},
	})
	return fake, runner, mailSrc
}

func verifyCorruptMailboxDrillFails(t *testing.T, fake *fakeBackupDir, mailSrc string, now time.Time) {
	t.Helper()
	badRunner := NewRunner(RunnerDeps{
		Dir: fake,
		DumpCommand: func(_ context.Context, _ string, _ bool, w io.Writer) error {
			_, err := w.Write([]byte(validTestSQLDump))
			return err
		},
		StageMail: func(_ context.Context, dest string) error {
			target := filepath.Join(dest, "user", "example.com", "alice")
			snapshotMailboxIntoStage(t, mailSrc, target)
			return os.RemoveAll(filepath.Join(target, "cid"))
		},
	})
	pol := fake.policies[1]
	pol.DrillMode = DrillDisabled
	fake.policies[1] = pol
	run2, err := badRunner.RunPolicy(context.Background(), 1, "manual", now.Add(time.Minute))
	if err != nil {
		t.Fatalf("RunPolicy 2: %v", err)
	}
	dr, err := badRunner.RunRestoreDrill(context.Background(), run2.ID, "manual", now.Add(2*time.Minute))
	if err == nil || dr.Status != "failed" {
		t.Fatalf("expected failed drill for missing cid/, got status=%q err=%v", dr.Status, err)
	}
}

func verifyDrillModeHelpers(t *testing.T, now time.Time) {
	t.Helper()
	for _, m := range []string{DrillDisabled, DrillAfterBackup, DrillWeekly, DrillMonthly} {
		if !ValidDrillMode(m) {
			t.Fatalf("ValidDrillMode(%q) = false", m)
		}
	}
	if ValidDrillMode("hourly") {
		t.Fatal("ValidDrillMode(hourly) should be false")
	}
	if ComputeNextDrillRun(DrillWeekly, now) <= now.Unix() || ComputeNextDrillRun(DrillMonthly, now) <= now.Unix() {
		t.Fatal("expected future timestamp for weekly/monthly drill")
	}
	if ComputeNextDrillRun(DrillAfterBackup, now) != 0 {
		t.Fatal("after_backup should not schedule a standalone next timestamp")
	}
}
