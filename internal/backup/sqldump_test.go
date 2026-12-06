package backup

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"strings"
	"testing"

	mysqldriver "github.com/go-sql-driver/mysql"

	"hermex/internal/directory"
)

func TestPureGoDumpAndRestoreRoundTripMariaDB(t *testing.T) {
	dsn := os.Getenv("HERMEX_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("HERMEX_TEST_MYSQL_DSN not set; skipping MariaDB pure-Go dump test")
	}
	srcDB, srcName := openSuffixDB(t, dsn, "_backup_src")
	dstDB, _ := openSuffixDB(t, dsn, "_backup_dst")

	srcDir := directory.NewSQL(srcDB)
	if err := srcDir.EnsureSchema(); err != nil {
		t.Fatalf("src EnsureSchema: %v", err)
	}
	if _, err := srcDir.CreateDomain("backup-test.example", "/tmp/d"); err != nil {
		t.Fatalf("CreateDomain: %v", err)
	}
	// Seed one system_logs row and verify default exclude skips data while preserving DDL.
	if _, err := srcDB.Exec(`INSERT INTO system_logs (occurred_at_ns, level, subsystem, event, fields_json, err) VALUES (1, 'info', 'admin', 'test.event', '{"k":"v''quote"}', '')`); err != nil {
		t.Fatalf("seed system_logs: %v", err)
	}

	var buf bytes.Buffer
	if err := DumpDatabaseSQL(context.Background(), srcDB, srcName, false, &buf); err != nil {
		t.Fatalf("DumpDatabaseSQL: %v", err)
	}
	if err := RestoreDatabaseSQL(context.Background(), dstDB, bytes.NewReader(buf.Bytes())); err != nil {
		t.Fatalf("RestoreDatabaseSQL: %v", err)
	}
	verifyRestoredDBCounts(t, dstDB)
}

func verifyRestoredDBCounts(t *testing.T, dstDB *sql.DB) {
	t.Helper()
	var domCount int
	if err := dstDB.QueryRow(`SELECT COUNT(*) FROM domains WHERE domainname = 'backup-test.example'`).Scan(&domCount); err != nil {
		t.Fatalf("query restored domain: %v", err)
	}
	if domCount != 1 {
		t.Fatalf("restored domain count = %d, want 1", domCount)
	}
	var logCount int
	if err := dstDB.QueryRow(`SELECT COUNT(*) FROM system_logs`).Scan(&logCount); err != nil {
		t.Fatalf("query restored system_logs: %v", err)
	}
	if logCount != 0 {
		t.Fatalf("restored system_logs count = %d with includeLogs=false, want 0", logCount)
	}
}

func openSuffixDB(t *testing.T, dsn, suffix string) (*sql.DB, string) {
	t.Helper()
	cfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatalf("parse DSN: %v", err)
	}
	dbName := cfg.DBName + suffix
	cfg.DBName = ""
	boot, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := boot.Exec("DROP DATABASE IF EXISTS `" + dbName + "`"); err != nil {
		t.Fatal(err)
	}
	if _, err := boot.Exec("CREATE DATABASE `" + dbName + "`"); err != nil {
		t.Fatal(err)
	}
	if err := boot.Close(); err != nil {
		t.Fatal(err)
	}
	cfg.DBName = dbName
	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil && !strings.Contains(err.Error(), "closed") {
			t.Errorf("close %s: %v", dbName, err)
		}
	})
	return db, dbName
}
