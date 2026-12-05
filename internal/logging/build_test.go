package logging_test

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	mysqldriver "github.com/go-sql-driver/mysql"

	"hermex/internal/logging"
)

func TestMultiSinkFansOut(t *testing.T) {
	a, b := &capture{}, &capture{}
	m := logging.NewMultiSink(a, nil, b)
	m.Write(logging.Event{Subsystem: logging.IMAP, Name: "x"})
	if len(a.events) != 1 || len(b.events) != 1 {
		t.Fatalf("fan-out delivered a=%d b=%d, want 1 each", len(a.events), len(b.events))
	}
}

func TestBuildStderrOnlyWhenNoDSN(t *testing.T) {
	log, closeFn := logging.Build("test", "", "")
	if log == nil {
		t.Fatal("Build returned a nil logger")
	}
	log.Info(logging.System, "startup", nil)
	if err := closeFn(); err != nil {
		t.Errorf("close: %v", err)
	}
}

func TestBuildFallsBackOnBadDSN(t *testing.T) {
	log, closeFn := logging.Build("test", "http://invalid", "")
	if log == nil {
		t.Fatal("Build returned a nil logger for malformed DSN")
	}
	log.Info(logging.System, "startup", nil)
	if err := closeFn(); err != nil {
		t.Errorf("close: %v", err)
	}
}

func openCleanBuildTestDB(t *testing.T, rawDSN string) (string, *sql.DB) {
	t.Helper()
	cfg, err := mysqldriver.ParseDSN(rawDSN)
	if err != nil {
		t.Fatal(err)
	}
	dbName := cfg.DBName + "_log_build"
	cfg.DBName = ""
	rootDB, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	if res, eErr := rootDB.Exec("CREATE DATABASE IF NOT EXISTS `" + dbName + "`"); eErr != nil || res == nil {
		t.Fatalf("create db: %v", eErr)
	}
	if cErr := rootDB.Close(); cErr != nil {
		t.Fatal(cErr)
	}
	cfg.DBName = dbName
	testDSN := cfg.FormatDSN()
	db, err := sql.Open("mysql", testDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cErr := db.Close(); cErr != nil {
			t.Errorf("close db: %v", cErr)
		}
	})
	if res, dErr := db.Exec("DROP TABLE IF EXISTS system_logs"); dErr != nil || res == nil {
		t.Fatalf("drop system_logs: %v", dErr)
	}
	return testDSN, db
}

func TestBuildIntegration(t *testing.T) {
	rawDSN := os.Getenv("HERMEX_TEST_MYSQL_DSN")
	if rawDSN == "" {
		t.Skip("HERMEX_TEST_MYSQL_DSN not set (needs MariaDB)")
	}
	testDSN, db := openCleanBuildTestDB(t, rawDSN)

	log, closeFn := logging.Build("test", testDSN, t.TempDir())
	log.Info(logging.System, "startup", logging.Fields{"daemon": "test"})
	if err := closeFn(); err != nil {
		t.Fatalf("close: %v", err)
	}

	var count int
	if err := db.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM system_logs WHERE event = 'startup'`).Scan(&count); err != nil {
		t.Fatalf("count startup: %v", err)
	}
	if count != 1 {
		t.Errorf("startup events = %d, want 1", count)
	}
}

func TestBuildWithUnwritableSpillDirFallsBack(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}

	var log *logging.Logger
	var closeFn func() error
	out := captureStderr(t, func() {
		log, closeFn = logging.Build("hermex-test", "http://invalid", blocker)
	})
	if log == nil {
		t.Fatal("Build returned a nil logger")
	}
	if err := closeFn(); err != nil {
		t.Errorf("close: %v", err)
	}
	if !strings.Contains(out, "logging.spill.unavailable") || !strings.Contains(out, "process.start") {
		t.Errorf("unexpected stderr:\n%s", out)
	}
	raw, err := os.ReadFile(blocker)
	if err != nil || string(raw) != "keep" {
		t.Fatalf("blocking file changed or unread: err=%v raw=%q", err, string(raw))
	}
}
