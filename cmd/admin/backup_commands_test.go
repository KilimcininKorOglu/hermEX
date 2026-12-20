package main

import (
	"compress/gzip"
	"database/sql"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"hermex/internal/config"
)

func TestBackupDBCommandRegistered(t *testing.T) {
	cmd, ok := lookup("backup-db")
	if !ok || cmd.name != "backup-db" {
		t.Fatalf("backup-db not registered in commands table")
	}
}

func TestParseBackupDBFlags(t *testing.T) {
	opts, err := parseBackupDBFlags([]string{"--include-logs", "--output=/var/lib/hermex/backup/custom.sql.gz"}, func(string) string { return "" })
	if err != nil {
		t.Fatalf("parseBackupDBFlags failed: %v", err)
	}
	if !opts.IncludeLogs || opts.Output != "/var/lib/hermex/backup/custom.sql.gz" {
		t.Fatalf("unexpected opts: %+v", opts)
	}

	optsEnv, err := parseBackupDBFlags(nil, func(k string) string {
		if k == "HERMEX_BACKUP_INCLUDE_LOGS" {
			return "1"
		}
		return ""
	})
	if err != nil || !optsEnv.IncludeLogs {
		t.Fatalf("expected HERMEX_BACKUP_INCLUDE_LOGS=1 to enable logs: opts=%+v err=%v", optsEnv, err)
	}

	badFlags := []string{"--bogus", "--output=", "--output=bad\x00path", "--output=   "}
	for idx := range badFlags {
		bad := badFlags[idx]
		if parsed, err := parseBackupDBFlags([]string{bad}, func(string) string { return "" }); err == nil {
			t.Errorf("parseBackupDBFlags(%q) should fail, got %+v", bad, parsed)
		}
	}
}

func TestDSNToDumpConnTCPAndPasswordSafety(t *testing.T) {
	conn, err := dsnToDumpConn("hermex:s3cr3t!@tcp(127.0.0.1:3307)/email?parseTime=true")
	if err != nil {
		t.Fatalf("dsnToDumpConn tcp failed: %v", err)
	}
	if conn.User != "hermex" || conn.Passwd != "s3cr3t!" || conn.Host != "127.0.0.1" {
		t.Fatalf("unexpected tcp user/host: %+v", conn)
	}
	if conn.Port != "3307" || conn.DBName != "email" {
		t.Fatalf("unexpected tcp port/db: %+v", conn)
	}
	args := baseDumpArgs(conn)
	if slices.Contains(args, "s3cr3t!") {
		t.Fatal("password must never appear in CLI args")
	}
	env := childEnvWithPassword([]string{"PATH=/usr/bin", "MYSQL_PWD=old"}, conn.Passwd)
	if !slices.Contains(env, "MYSQL_PWD=s3cr3t!") || slices.Contains(env, "MYSQL_PWD=old") {
		t.Fatalf("unexpected MYSQL_PWD env handling: %v", env)
	}
}

func TestDSNToDumpConnUnixAndErrors(t *testing.T) {
	uconn, err := dsnToDumpConn("hermex:pw@unix(/run/mysqld/mysqld.sock)/maildb")
	if err != nil {
		t.Fatalf("dsnToDumpConn unix failed: %v", err)
	}
	if uconn.Socket != "/run/mysqld/mysqld.sock" || uconn.DBName != "maildb" {
		t.Fatalf("unexpected unix conn: %+v", uconn)
	}

	badDSNs := []string{"hermex:pw@tcp(127.0.0.1:3306)/", "not-a-dsn"}
	for idx := range badDSNs {
		badDSN := badDSNs[idx]
		if parsed, err := dsnToDumpConn(badDSN); err == nil {
			t.Errorf("dsnToDumpConn(%q) should fail, got %+v", badDSN, parsed)
		}
	}
}

func TestDefaultBackupDBPath(t *testing.T) {
	now := time.Date(2026, 12, 5, 14, 5, 6, 0, time.UTC)
	got := defaultBackupDBPath("/var/lib/hermex/mail", now)
	want := filepath.Join("/var/lib/hermex/backup", "email-20261205T140506Z.sql.gz")
	if got != want {
		t.Fatalf("defaultBackupDBPath = %q, want %q", got, want)
	}
}

func TestBuildDumpInvocations(t *testing.T) {
	ex := buildDumpInvocations("email", false, true)
	if len(ex) != 2 {
		t.Fatalf("expected 2 dump invocations when excluding logs, got %d", len(ex))
	}
	if !slices.Contains(ex[0], "--ignore-table=email.system_logs") {
		t.Fatalf("first invocation missing --ignore-table: %v", ex[0])
	}
	if !slices.Contains(ex[1], "--no-data") || !slices.Contains(ex[1], "system_logs") {
		t.Fatalf("second invocation missing --no-data for system_logs: %v", ex[1])
	}

	inc := buildDumpInvocations("email", true, true)
	if len(inc) != 1 || slices.Contains(inc[0], "--ignore-table=email.system_logs") {
		t.Fatalf("includeLogs=true should run full single dump: %v", inc)
	}
}

func readGzipTestFile(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open backup: %v", err)
	}
	defer closeLogged("test backup file", f)
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	defer closeLogged("test gzip reader", gz)
	raw, err := io.ReadAll(gz)
	if err != nil {
		t.Fatalf("read gzipped backup: %v", err)
	}
	return string(raw)
}

func TestRunBackupDBWithRunnerWritesAtomicGzip(t *testing.T) {
	tmp := t.TempDir()
	cfg := &config.Config{
		DatabaseDSN: "hermex:topsecret@tcp(127.0.0.1:3306)/email",
		DataDir:     filepath.Join(tmp, "mail"),
	}
	var calls [][]string
	runner := func(args, env []string, out io.Writer) error {
		calls = append(calls, append([]string(nil), args...))
		if slices.Contains(args, "topsecret") || !slices.Contains(env, "MYSQL_PWD=topsecret") {
			t.Fatalf("unsafe password handling in runner: args=%v env=%v", args, env)
		}
		n, wErr := out.Write([]byte("-- dump ok\n"))
		if wErr != nil || n == 0 {
			return wErr
		}
		return nil
	}
	res, err := runBackupDBWithRunner((*sql.DB)(nil), cfg, backupDBOpts{IncludeLogs: true}, time.Date(2026, 12, 5, 1, 2, 3, 0, time.UTC), runner)
	if err != nil {
		t.Fatalf("runBackupDBWithRunner failed: %v", err)
	}
	if len(calls) != 1 || !strings.HasSuffix(res.Path, ".sql.gz") || res.Size <= 0 {
		t.Fatalf("unexpected backup result: res=%+v calls=%d", res, len(calls))
	}
	if got := readGzipTestFile(t, res.Path); got != "-- dump ok\n" {
		t.Fatalf("unexpected gunzipped content: %q", got)
	}
}

func TestPureGoDumpRunnerFallbackRequiresDBHandle(t *testing.T) {
	fn := pureGoDumpRunner(nil)
	if err := fn([]string{"--single-transaction", "email"}, nil, io.Discard); err == nil {
		t.Fatal("expected error when both mariadb-dump binary and db handle are nil")
	}
}

func TestDrillAndRestoreItemCLICommands(t *testing.T) {
	for _, name := range []string{"backup-drills", "backup-browse", "backup-restores", "restore-item"} {
		if _, ok := lookup(name); !ok {
			t.Fatalf("command %q not registered", name)
		}
	}
	opts, err := parseRestoreItemCLIOpts([]string{
		"--run-id=7", "--source-mailbox=alice@example.com", "--target-mailbox=bob@example.com",
		"--mode=items", "--message-ids=10,20", "--destination-mode=recovery_folder",
		"--destination-folder=RestoredTest", "--skip-duplicates=true",
	})
	if err != nil {
		t.Fatalf("parseRestoreItemCLIOpts: %v", err)
	}
	if opts.runID != 7 || opts.req.TargetMailbox != "bob@example.com" || len(opts.req.MessageIDs) != 2 {
		t.Fatalf("unexpected opts: %+v", opts)
	}
	if _, err := parseRestoreItemCLIOpts([]string{"--source-mailbox=alice@example.com"}); err == nil {
		t.Fatal("expected error when neither --run-id nor --archive is set")
	}
}
