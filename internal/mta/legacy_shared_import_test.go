package mta

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"

	"hermex/internal/antispam"
	"hermex/internal/directory"
)

func openMTASharedDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("HERMEX_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("HERMEX_TEST_MYSQL_DSN not set; skipping MariaDB MTA shared-state test")
	}
	cfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatalf("parse DSN: %v", err)
	}
	cfg.DBName += "_mta_shared"
	bootCfg := *cfg
	bootCfg.DBName = ""
	boot, err := sql.Open("mysql", bootCfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	if res, eErr := boot.Exec("CREATE DATABASE IF NOT EXISTS `" + cfg.DBName + "` CHARACTER SET utf8mb4"); eErr != nil || res == nil {
		t.Fatalf("create db: err=%v res=%v", eErr, res)
	}
	if cErr := boot.Close(); cErr != nil {
		t.Fatal(cErr)
	}
	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeDBT(t, db) })
	return db
}

func closeDBT(t *testing.T, db *sql.DB) {
	t.Helper()
	if err := db.Close(); err != nil {
		t.Errorf("close db: %v", err)
	}
}

func openMTASharedTestDir(t *testing.T) *directory.SQLDirectory {
	t.Helper()
	db := openMTASharedDB(t)
	dir := directory.NewSQL(db)
	if err := dir.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	stmts := []string{
		`DELETE FROM av_quarantine_payloads`, `DELETE FROM av_quarantine`,
		`DELETE FROM moderation_payloads`, `DELETE FROM moderation_queue`,
		`DELETE FROM antispam_artifacts`,
	}
	for idx := range stmts {
		if res, eErr := db.Exec(stmts[idx]); eErr != nil || res == nil {
			t.Fatalf("%s: err=%v res=%v", stmts[idx], eErr, res)
		}
	}
	return dir
}

func TestMigrateLegacySharedFilesAndDBPayloads(t *testing.T) {
	dir := openMTASharedTestDir(t)
	dataDir := t.TempDir()

	qid, err := dir.QuarantineMessage(directory.QuarantineEntry{
		Direction: "inbound", MailFrom: "evil@ext.test", Recipients: []string{"a@b.test"},
		Subject: "EICAR", VirusName: "Eicar", DomainID: 1, CreatedAt: 100,
	})
	if err != nil {
		t.Fatal(err)
	}
	qPath := filepath.Join(dataDir, "quarantine", formatID(qid)+".eml")
	mustMkdirWrite(t, qPath, []byte("quarantine-eml-body"))

	mid, err := dir.EnqueueModeration(directory.ModerationEntry{
		RuleID: 1, RuleName: "Hold", ScopeType: "global", Direction: "any",
		MailFrom: "a@b.test", Recipients: []string{"c@d.test"}, Subject: "Held",
		CreatedAt: 200, ExpiresAt: 9999999999,
	})
	if err != nil {
		t.Fatal(err)
	}
	mPath := filepath.Join(dataDir, "moderation", formatID(mid)+".eml")
	mustMkdirWrite(t, mPath, []byte("From: a@b.test\r\nSubject: Held\r\n\r\nhello\r\n"))

	modelPath := filepath.Join(dataDir, antispam.ModelFileName)
	mustMkdirWrite(t, modelPath, []byte(`{"spam_tokens":{"viagra":3},"ham_tokens":{"hello":2},"spam_msgs":1,"ham_msgs":1}`))
	rulesPath := filepath.Join(dataDir, antispam.RulesFileName)
	mustMkdirWrite(t, rulesPath, []byte("body LOCAL_RULE /testpattern/\nscore LOCAL_RULE 1.5\n"))

	if err := MigrateLegacySharedFiles(dir, dataDir, nil); err != nil {
		t.Fatalf("MigrateLegacySharedFiles: %v", err)
	}
	assertMigratedFilesExist(t, qPath, mPath, modelPath, rulesPath)
	assertImportedDBRecords(t, dir, qid, mid)
	assertDBOnlyModerationPayload(t, dir)
}

func assertMigratedFilesExist(t *testing.T, paths ...string) {
	t.Helper()
	for idx := range paths {
		if _, statErr := os.Stat(paths[idx] + ".migrated"); statErr != nil {
			t.Fatalf("expected %s.migrated: %v", paths[idx], statErr)
		}
	}
}

func assertImportedDBRecords(t *testing.T, dir *directory.SQLDirectory, qid, mid int64) {
	t.Helper()
	qBody, qOK, err := dir.GetQuarantinePayload(qid)
	if err != nil || !qOK || string(qBody) != "quarantine-eml-body" {
		t.Fatalf("GetQuarantinePayload = (%q, %v, %v)", qBody, qOK, err)
	}
	preview, err := PreviewModerationWithDir(dir, nil, mid)
	if err != nil || preview == "" {
		t.Fatalf("PreviewModerationWithDir = (%q, %v)", preview, err)
	}
	if _, _, found, err := dir.GetAntispamArtifact(directory.AntispamArtifactBayesModel); err != nil || !found {
		t.Fatalf("bayes model missing in DB: found=%v err=%v", found, err)
	}
	if _, _, found, err := dir.GetAntispamArtifact(directory.AntispamArtifactSARules); err != nil || !found {
		t.Fatalf("sa rules missing in DB: found=%v err=%v", found, err)
	}
}

func assertDBOnlyModerationPayload(t *testing.T, dir *directory.SQLDirectory) {
	t.Helper()
	mid2, err := dir.EnqueueModeration(directory.ModerationEntry{
		RuleID: 1, RuleName: "Hold2", ScopeType: "global", Direction: "any",
		MailFrom: "a@b.test", Recipients: []string{"c@d.test"}, CreatedAt: 300,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := saveModerationBytes(dir, nil, mid2, []byte("db-only-mod"), time.Now().Unix()); err != nil {
		t.Fatalf("saveModerationBytes DB: %v", err)
	}
	if got, err := PreviewModerationWithDir(dir, nil, mid2); err != nil || got != "db-only-mod" {
		t.Fatalf("PreviewModerationWithDir DB = (%q, %v)", got, err)
	}
	if err := removeModerationBytes(dir, nil, mid2); err != nil {
		t.Fatalf("removeModerationBytes DB: %v", err)
	}
}

func mustMkdirWrite(t *testing.T, p string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func formatID(v int64) string {
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}
