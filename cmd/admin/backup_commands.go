package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"

	"hermex/internal/atomicfile"
	"hermex/internal/backup"
	"hermex/internal/config"
)

var backupCommands = []command{
	{
		name:    "backup-db",
		args:    "[options]...",
		note:    "dump the directory MariaDB database to gzip SQL: --include-logs, --output=PATH",
		minArgs: 1, maxArgs: 0,
		run: runBackupDB,
	},
}

func init() {
	commands = append(commands, backupCommands...)
}

type backupDBOpts struct {
	IncludeLogs bool
	Output      string
}

type backupDBResult struct {
	Path        string
	Size        int64
	IncludeLogs bool
}

type dumpConn struct {
	User   string
	Passwd string
	Socket string
	Host   string
	Port   string
	DBName string
}

type dumpRunner func(args, env []string, out io.Writer) error

func runBackupDB(c *cmdContext) {
	opts, err := parseBackupDBFlags(c.args[1:], os.Getenv)
	if err != nil {
		log.Fatalf("hermex-admin: backup-db: %v", err)
	}
	res, err := runBackupDBOp(c.db, c.cfg, opts)
	if err != nil {
		log.Fatalf("hermex-admin: backup-db: %v", err)
	}
	outf("database backed up to %s (%d bytes, include_logs=%t)\n", res.Path, res.Size, res.IncludeLogs)
}

func runBackupDBOp(db *sql.DB, cfg *config.Config, opts backupDBOpts) (backupDBResult, error) {
	bin, err := findDumpBinary()
	if err == nil {
		return runBackupDBWithRunner(db, cfg, opts, time.Now().UTC(), execDumpRunner(bin))
	}
	return runBackupDBWithRunner(db, cfg, opts, time.Now().UTC(), pureGoDumpRunner(db))
}

func pureGoDumpRunner(db *sql.DB) dumpRunner {
	return func(args, _ []string, out io.Writer) error {
		if db == nil {
			return errors.New("neither mariadb-dump binary nor open database handle available")
		}
		if hasArg(args, "--no-data") {
			return nil
		}
		includeLogs := !containsArgPrefix(args, "--ignore-table=")
		dbName := args[len(args)-1]
		return backup.DumpDatabaseSQL(context.Background(), db, dbName, includeLogs, out)
	}
}

func hasArg(args []string, want string) bool {
	for _, a := range args {
		if a == want {
			return true
		}
	}
	return false
}

func containsArgPrefix(args []string, prefix string) bool {
	for _, a := range args {
		if strings.HasPrefix(a, prefix) {
			return true
		}
	}
	return false
}

func parseBackupDBFlags(args []string, getenv func(string) string) (backupDBOpts, error) {
	var opts backupDBOpts
	if getenv != nil {
		v := strings.TrimSpace(strings.ToLower(getenv("HERMEX_BACKUP_INCLUDE_LOGS")))
		opts.IncludeLogs = v == "1" || v == "true" || v == "yes"
	}
	for idx := range args {
		a := args[idx]
		switch {
		case a == "--include-logs":
			opts.IncludeLogs = true
		case strings.HasPrefix(a, "--output="):
			val := strings.TrimSpace(strings.TrimPrefix(a, "--output="))
			if val == "" || strings.ContainsRune(val, '\x00') {
				return backupDBOpts{}, fmt.Errorf("invalid --output path")
			}
			opts.Output = val
		default:
			return backupDBOpts{}, fmt.Errorf("unknown option %q", a)
		}
	}
	return opts, nil
}

func defaultBackupDBPath(dataDir string, now time.Time) string {
	parent := "."
	if strings.TrimSpace(dataDir) != "" {
		parent = filepath.Dir(filepath.Clean(dataDir))
	}
	name := fmt.Sprintf("email-%s.sql.gz", now.UTC().Format("20060102T150405Z"))
	return filepath.Join(parent, "backup", name)
}

func dsnToDumpConn(dsn string) (dumpConn, error) {
	parsed, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		return dumpConn{}, fmt.Errorf("parse DSN: %w", err)
	}
	dbName := strings.TrimSpace(parsed.DBName)
	if dbName == "" {
		return dumpConn{}, errors.New("database name is empty in DSN")
	}
	conn := dumpConn{
		User:   parsed.User,
		Passwd: parsed.Passwd,
		DBName: dbName,
	}
	if parsed.Net == "unix" {
		if strings.TrimSpace(parsed.Addr) == "" {
			return dumpConn{}, errors.New("unix socket path is empty in DSN")
		}
		conn.Socket = parsed.Addr
		return conn, nil
	}
	host, port := splitHostPortDefault(parsed.Addr, "127.0.0.1", "3306")
	conn.Host = host
	conn.Port = port
	return conn, nil
}

func splitHostPortDefault(addr, defHost, defPort string) (string, string) {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return defHost, defPort
	}
	host, port, err := net.SplitHostPort(trimmed)
	if err != nil {
		return trimmed, defPort
	}
	if host == "" {
		host = defHost
	}
	if port == "" {
		port = defPort
	}
	return host, port
}

func baseDumpArgs(conn dumpConn) []string {
	var args []string
	if conn.Socket != "" {
		args = append(args, "--protocol=socket", "-S", conn.Socket)
	} else {
		args = append(args, "--protocol=tcp", "-h", conn.Host, "-P", conn.Port)
	}
	if conn.User != "" {
		args = append(args, "-u", conn.User)
	}
	return args
}

func childEnvWithPassword(baseEnv []string, passwd string) []string {
	out := make([]string, 0, len(baseEnv)+1)
	for idx := range baseEnv {
		if !strings.HasPrefix(baseEnv[idx], "MYSQL_PWD=") {
			out = append(out, baseEnv[idx])
		}
	}
	if passwd != "" {
		out = append(out, "MYSQL_PWD="+passwd)
	}
	return out
}

func buildDumpInvocations(dbName string, includeLogs, hasLogs bool) [][]string {
	if includeLogs || !hasLogs {
		return [][]string{{"--single-transaction", "--routines", "--triggers", dbName}}
	}
	return [][]string{
		{"--single-transaction", "--routines", "--triggers", "--ignore-table=" + dbName + ".system_logs", dbName},
		{"--no-data", "--single-transaction", "--no-create-db", dbName, "system_logs"},
	}
}

func hasSystemLogsTable(db *sql.DB) (bool, error) {
	if db == nil {
		return false, nil
	}
	var name string
	err := db.QueryRow("SHOW TABLES LIKE 'system_logs'").Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("check system_logs table: %w", err)
	}
	return name != "", nil
}

func findDumpBinary() (string, error) {
	candidates := []string{"mariadb-dump", "mysqldump"}
	for idx := range candidates {
		if path, err := exec.LookPath(candidates[idx]); err == nil {
			return path, nil
		}
	}
	return "", errors.New("neither mariadb-dump nor mysqldump found in PATH")
}

func execDumpRunner(bin string) dumpRunner {
	return func(args, env []string, out io.Writer) error {
		// #nosec G204 -- binary is resolved via LookPath and args come from parsed DSN and fixed flags
		cmd := exec.Command(bin, args...)
		cmd.Env = env
		cmd.Stdout = out
		var errBuf bytes.Buffer
		cmd.Stderr = &errBuf
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("%s: %w (%s)", filepath.Base(bin), err, strings.TrimSpace(errBuf.String()))
		}
		return nil
	}
}

func runBackupDBWithRunner(db *sql.DB, cfg *config.Config, opts backupDBOpts, now time.Time, runCmd dumpRunner) (backupDBResult, error) {
	if cfg == nil {
		return backupDBResult{}, errors.New("config is required")
	}
	conn, err := dsnToDumpConn(cfg.DatabaseDSN)
	if err != nil {
		return backupDBResult{}, err
	}
	hasLogs, err := hasSystemLogsTable(db)
	if err != nil {
		return backupDBResult{}, err
	}
	outPath := opts.Output
	if outPath == "" {
		outPath = defaultBackupDBPath(cfg.DataDir, now)
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o750); err != nil {
		return backupDBResult{}, fmt.Errorf("create backup directory: %w", err)
	}
	if err := writeGzippedDump(outPath, conn, opts.IncludeLogs, hasLogs, runCmd); err != nil {
		return backupDBResult{}, err
	}
	info, statErr := os.Stat(outPath)
	if statErr != nil {
		return backupDBResult{}, fmt.Errorf("stat backup output: %w", statErr)
	}
	return backupDBResult{Path: outPath, Size: info.Size(), IncludeLogs: opts.IncludeLogs}, nil
}

func writeGzippedDump(outPath string, conn dumpConn, includeLogs, hasLogs bool, runCmd dumpRunner) error {
	base := baseDumpArgs(conn)
	env := childEnvWithPassword(os.Environ(), conn.Passwd)
	invocations := buildDumpInvocations(conn.DBName, includeLogs, hasLogs)
	return atomicfile.WriteFunc(outPath, 0o600, func(w io.Writer) error {
		gz := gzip.NewWriter(w)
		for idx := range invocations {
			args := make([]string, 0, len(base)+len(invocations[idx]))
			args = append(args, base...)
			args = append(args, invocations[idx]...)
			if err := runCmd(args, env, gz); err != nil {
				return errors.Join(err, gz.Close())
			}
		}
		return gz.Close()
	})
}
