package logging

import (
	"database/sql"
	"os"
	"testing"

	mysqldriver "github.com/go-sql-driver/mysql"
)

func mustNoErr(t *testing.T, err error, what string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
}

func wantEq[T comparable](t *testing.T, got, want T, what string) {
	t.Helper()
	if got != want {
		t.Errorf("%s = %v, want %v", what, got, want)
	}
}

// mustMySQLTestDSN creates a clean per-test database for logging integration tests
// and returns both the DSN and an open admin handle for assertions.
func mustMySQLTestDSN(t *testing.T, suffix string) (string, *sql.DB) {
	t.Helper()
	rawDSN := os.Getenv("HERMEX_TEST_MYSQL_DSN")
	if rawDSN == "" {
		t.Skip("HERMEX_TEST_MYSQL_DSN not set (needs MariaDB)")
	}
	cfg, err := mysqldriver.ParseDSN(rawDSN)
	mustNoErr(t, err, "parse HERMEX_TEST_MYSQL_DSN")
	dbName := cfg.DBName + suffix
	cfg.DBName = ""
	rootDB, err := sql.Open("mysql", cfg.FormatDSN())
	mustNoErr(t, err, "open root sql handle")
	res, err := rootDB.Exec("CREATE DATABASE IF NOT EXISTS `" + dbName + "`")
	if err != nil || res == nil {
		t.Fatalf("create test database %s: err=%v", dbName, err)
	}
	mustNoErr(t, rootDB.Close(), "close root sql handle")

	cfg.DBName = dbName
	testDSN := cfg.FormatDSN()
	db, err := sql.Open("mysql", testDSN)
	mustNoErr(t, err, "open test log db")
	dropRes, dErr := db.Exec("DROP TABLE IF EXISTS system_logs")
	if dErr != nil || dropRes == nil {
		t.Fatalf("drop existing system_logs: err=%v", dErr)
	}
	t.Cleanup(func() {
		if cErr := db.Close(); cErr != nil {
			t.Errorf("close test log db: %v", cErr)
		}
	})
	return testDSN, db
}
