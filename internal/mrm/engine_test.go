package mrm

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcfg"
)

func mustMRM(t *testing.T, what string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
}

func openMRMTestDB(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	cfg, err := mysqldriver.ParseDSN(dsn)
	mustMRM(t, "parse dsn", err)
	cfg.DBName = "hermex_test_mrm"
	baseCfg := *cfg
	baseCfg.DBName = ""
	adminDB, err := sql.Open("mysql", baseCfg.FormatDSN())
	mustMRM(t, "open admin db", err)
	defer func() {
		if cErr := adminDB.Close(); cErr != nil {
			t.Logf("close admin db: %v", cErr)
		}
	}()
	_, err = adminDB.Exec("CREATE DATABASE IF NOT EXISTS `hermex_test_mrm`")
	mustMRM(t, "create db", err)
	db, err := sql.Open("mysql", cfg.FormatDSN())
	mustMRM(t, "open db", err)
	t.Cleanup(func() {
		if cErr := db.Close(); cErr != nil {
			t.Logf("close db: %v", cErr)
		}
	})
	return db
}

func openMRMTestDir(t *testing.T) (*directory.SQLDirectory, *sql.DB) {
	t.Helper()
	dsn := os.Getenv("HERMEX_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("HERMEX_TEST_MYSQL_DSN not set; skipping MariaDB MRM test")
	}
	db := openMRMTestDB(t, dsn)
	dir := directory.NewSQL(db)
	mustMRM(t, "ensure schema", dir.EnsureSchema())
	for _, tbl := range []string{"mrm_runs", "retention_policy_tags", "retention_policies", "retention_tags", "litigation_holds", "users", "domains"} {
		_, err := db.Exec("DELETE FROM " + tbl)
		mustMRM(t, "clean "+tbl, err)
	}
	return dir, db
}

func sampleEvaluatePolicy() *IndexedPolicy {
	return IndexPolicy(directory.RetentionPolicy{
		ID: 1, Name: "TestPolicy",
		Tags: []directory.RetentionTag{
			{GUID: "G-DPT-DEL", Name: "DPT Del 10d", TagType: directory.RetentionTagAll, RetentionDays: 10, Action: directory.RetentionActionDeleteAndAllowRecovery},
			{GUID: "G-RPT-INBOX", Name: "Inbox 20d", TagType: directory.RetentionTagInbox, RetentionDays: 20, Action: directory.RetentionActionMoveToDeletedItems},
			{GUID: "G-CAT-SHORT-DEL", Name: "Cat Legal 30d", TagType: directory.RetentionTagCategory, CategoryName: "Legal", RetentionDays: 30, Action: directory.RetentionActionDeleteAndAllowRecovery},
			{GUID: "G-CAT-LONG-DEL", Name: "Cat Tax 180d", TagType: directory.RetentionTagCategory, CategoryName: "Tax", RetentionDays: 180, Action: directory.RetentionActionDeleteAndAllowRecovery},
			{GUID: "G-CAT-ARCH-30", Name: "Cat Arch 30d", TagType: directory.RetentionTagCategory, CategoryName: "Project", RetentionDays: 30, Action: directory.RetentionActionMoveToArchive},
			{GUID: "G-CAT-ARCH-90", Name: "Cat Arch 90d", TagType: directory.RetentionTagCategory, CategoryName: "Finance", RetentionDays: 90, Action: directory.RetentionActionMoveToArchive},
			{GUID: "G-EXP", Name: "Explicit Never", TagType: directory.RetentionTagPersonal, RetentionDays: 0, Action: directory.RetentionActionNone},
		},
	})
}

func assertTagGUID(t *testing.T, label string, tag *directory.RetentionTag, want string) {
	t.Helper()
	if tag == nil || tag.GUID != want {
		t.Fatalf("%s: expected tag %s, got %+v", label, want, tag)
	}
}

func TestEvaluatePriorityAndCategoryConflicts(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	old := now.AddDate(0, 0, -100)
	ip := sampleEvaluatePolicy()

	// Multi-category conflict: delete picks longest (Tax 180d -> not due at 100d); archive picks shortest (Project 30d -> due at 100d).
	dec := EvaluateMessage(ip, int64(mapi.PrivateFIDInbox), objectstore.RetentionStamp{}, objectstore.MRMMessageRow{
		ReceivedTime: old,
		Categories:   []string{"Legal", "Tax", "Finance", "Project"},
	}, false, now)
	assertTagGUID(t, "longest delete", dec.PolicyTag, "G-CAT-LONG-DEL")
	assertTagGUID(t, "shortest archive", dec.ArchiveTag, "G-CAT-ARCH-30")
	if dec.ExecuteAction != directory.RetentionActionMoveToArchive {
		t.Fatalf("expected due MoveToArchive, got %q", dec.ExecuteAction)
	}

	// Explicit item tag beats Category & Folder/DPT.
	decExp := EvaluateMessage(ip, int64(mapi.PrivateFIDInbox), objectstore.RetentionStamp{}, objectstore.MRMMessageRow{
		ReceivedTime: old,
		Categories:   []string{"Legal"},
		Stamp: objectstore.RetentionStamp{
			HasPolicyTag:    true,
			PolicyTag:       "G-EXP",
			RetentionPeriod: 0,
			RetentionFlags:  mapi.RetentionFlagExplicitTag,
		},
	}, false, now)
	assertTagGUID(t, "explicit tag", decExp.PolicyTag, "G-EXP")
	if decExp.ExecuteAction != "" {
		t.Fatalf("expected no action on Never explicit tag, got %q", decExp.ExecuteAction)
	}

	// RetentionHold skips due execution.
	decHold := EvaluateMessage(ip, int64(mapi.PrivateFIDInbox), objectstore.RetentionStamp{}, objectstore.MRMMessageRow{
		ReceivedTime: old,
		Categories:   []string{"Legal"},
	}, true, now)
	if !decHold.HoldSkipped || decHold.ExecuteAction != "" {
		t.Fatalf("expected HoldSkipped=true and empty ExecuteAction, got %+v", decHold)
	}
}

func seedRunnerTestEnv(t *testing.T, dir *directory.SQLDirectory, now time.Time) (maildir, archDir string) {
	t.Helper()
	root := t.TempDir()
	_, err := dir.CreateDomain("mrmrun.test", filepath.Join(root, "domain"))
	mustMRM(t, "create domain", err)
	maildir = filepath.Join(root, "user", "alice")
	_, err = dir.CreateUser("alice@mrmrun.test", "secret-pw1", maildir)
	mustMRM(t, "create user", err)
	archDir = filepath.Join(root, "archive", "alice")
	quota := int64(10240)
	_, err = dir.EnableUserArchive("alice@mrmrun.test", archDir, "", &quota)
	mustMRM(t, "enable archive", err)

	archTagID, err := dir.CreateRetentionTag(directory.RetentionTag{
		Name: "Inbox Archive 30d", TagType: directory.RetentionTagInbox, RetentionDays: 30, Action: directory.RetentionActionMoveToArchive, IsVisible: true,
	})
	mustMRM(t, "create arch tag", err)
	junkTagID, err := dir.CreateRetentionTag(directory.RetentionTag{
		Name: "Junk Purge 7d", TagType: directory.RetentionTagJunkEmail, RetentionDays: 7, Action: directory.RetentionActionPermanentlyDelete, IsVisible: true,
	})
	mustMRM(t, "create junk tag", err)
	polID, err := dir.CreateRetentionPolicy(directory.RetentionPolicy{
		Name: "RunnerPolicy", TagIDs: []int64{archTagID, junkTagID},
	})
	mustMRM(t, "create policy", err)
	_, err = dir.SetUserRetention("alice@mrmrun.test", &polID, false, "")
	mustMRM(t, "assign user retention", err)

	st, err := objectstore.OpenExisting(maildir)
	mustMRM(t, "open user store", err)
	oldTime := now.AddDate(0, 0, -60)
	_, err = st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte("From: a@mrmrun.test\r\nTo: alice@mrmrun.test\r\nSubject: Old Inbox\r\n\r\narchive me\r\n"), oldTime, 0)
	mustMRM(t, "append inbox", err)
	_, err = st.AppendMessage(int64(mapi.PrivateFIDJunk), []byte("From: spam@mrmrun.test\r\nTo: alice@mrmrun.test\r\nSubject: Old Junk\r\n\r\nhold me\r\n"), oldTime, 0)
	mustMRM(t, "append junk", err)
	mustMRM(t, "close user store", st.Close())
	return maildir, archDir
}

func assertRunnerStoresAfterSweep(t *testing.T, maildir, archDir string) {
	t.Helper()
	archSt, err := objectstore.OpenExisting(archDir)
	mustMRM(t, "open archive store", err)
	defer func() {
		if cErr := archSt.Close(); cErr != nil {
			t.Logf("close archive store: %v", cErr)
		}
	}()
	archMsgs, err := archSt.ListMessages(int64(mapi.PrivateFIDInbox))
	mustMRM(t, "list archive inbox", err)
	if len(archMsgs) != 1 || archMsgs[0].Subject != "Old Inbox" {
		t.Fatalf("archive inbox msgs = %+v", archMsgs)
	}

	priSt, err := objectstore.OpenExisting(maildir)
	mustMRM(t, "open primary store", err)
	defer func() {
		if cErr := priSt.Close(); cErr != nil {
			t.Logf("close primary store: %v", cErr)
		}
	}()
	_, foundFAI, err := priSt.FindAssociatedByClass(int64(mapi.PrivateFIDInbox), oxcfg.MRMConfigClass)
	mustMRM(t, "find FAI", err)
	if !foundFAI {
		t.Fatal("expected IPM.Configuration.MRM FAI in Inbox")
	}
	held, err := priSt.ListHeldItems(10)
	mustMRM(t, "list held items", err)
	if len(held) != 1 || held[0].State != objectstore.DeletedStatePurgedHeld {
		t.Fatalf("expected Junk item preserved as DeletedStatePurgedHeld, got %+v", held)
	}
}

func TestRunnerArchivesAndHonorsDryRunAndLitigationHold(t *testing.T) {
	dir, _ := openMRMTestDir(t)
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	maildir, archDir := seedRunnerTestEnv(t, dir, now)

	// Dry run simulates without mutating stores.
	runner := NewRunner(dir, 0, nil)
	runner.SetClock(func() time.Time { return now })
	dry := true
	dryRun, err := runner.RunOnce(context.Background(), "manual", "tester", &dry)
	mustMRM(t, "dry run", err)
	if dryRun.ItemsArchived != 1 || dryRun.ItemsPurged != 1 {
		t.Fatalf("dry run counts = %+v, want 1 archived and 1 purged simulated", dryRun)
	}

	// Put Litigation Hold on user before real run so Junk purge converts to PurgeToHold instead of deleting.
	_, err = dir.CreateLitigationHold(directory.LitigationHold{
		TargetType: directory.HoldTargetUser, TargetLabel: "alice@mrmrun.test", Enabled: true, Reason: "audit",
	})
	mustMRM(t, "create lit hold", err)

	realDry := false
	realRun, err := runner.RunOnce(context.Background(), "manual", "tester", &realDry)
	mustMRM(t, "real run", err)
	if realRun.ItemsArchived != 1 || realRun.ItemsHeldSkipped != 1 || realRun.ItemsPurged != 0 {
		t.Fatalf("real run counts under lit hold = %+v, want archived=1 held_skipped=1 purged=0", realRun)
	}
	assertRunnerStoresAfterSweep(t, maildir, archDir)
}
