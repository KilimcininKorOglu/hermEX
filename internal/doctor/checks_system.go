package doctor

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	diskWarnPct = 85.0
	diskFailPct = 95.0
)

func checkConfigFile(deps Deps) []Check {
	checks := make([]Check, 0, 2)
	checks = append(checks, checkConfigFileMode(deps.ConfigPath))
	if deps.Cfg != nil {
		checks = append(checks, checkConfigSecrets(deps))
	}
	return checks
}

func checkConfigFileMode(cfgPath string) Check {
	path := strings.TrimSpace(cfgPath)
	if path == "" {
		return Check{Name: "config.permissions", Category: "config", Status: StatusSkip, Detail: "config path not provided"}
	}
	info, err := os.Stat(path)
	if err != nil {
		return Check{Name: "config.permissions", Category: "config", Status: StatusFail, Detail: fmt.Sprintf("stat %s: %v", filepath.Base(path), err)}
	}
	if !info.Mode().IsRegular() {
		return Check{Name: "config.permissions", Category: "config", Status: StatusFail, Detail: "config path is not a regular file"}
	}
	mode := info.Mode().Perm()
	if mode&0o007 != 0 {
		return Check{Name: "config.permissions", Category: "config", Status: StatusFail, Detail: fmt.Sprintf("mode %04o is world-accessible (want 0600 or 0640)", mode)}
	}
	if mode&0o020 != 0 {
		return Check{Name: "config.permissions", Category: "config", Status: StatusWarn, Detail: fmt.Sprintf("mode %04o is group-writable (want 0600 or 0640)", mode)}
	}
	return Check{Name: "config.permissions", Category: "config", Status: StatusPass, Detail: fmt.Sprintf("mode %04o", mode)}
}

func checkConfigSecrets(deps Deps) Check {
	cfg := deps.Cfg
	missingWarn := make([]string, 0, 5)
	if strings.TrimSpace(cfg.WebmailSecret) == "" {
		missingWarn = append(missingWarn, "webmail_secret")
	}
	if strings.TrimSpace(cfg.AdminSecret) == "" {
		missingWarn = append(missingWarn, "admin_secret")
	}
	if strings.TrimSpace(cfg.KeySecret) == "" {
		missingWarn = append(missingWarn, "key_secret")
	}
	if strings.TrimSpace(cfg.DigestSecret) == "" {
		missingWarn = append(missingWarn, "digest_secret")
	}
	if cfg.NotifyURL != "" && strings.TrimSpace(cfg.NotifySecret) == "" {
		missingWarn = append(missingWarn, "notify_secret")
	}
	if cfg.ClusterEdgeOnly && strings.TrimSpace(cfg.InternalPodSecret) == "" {
		return Check{Name: "config.secrets", Category: "config", Status: StatusFail, Detail: "internal_pod_secret is required when cluster_edge_only is true"}
	}
	if len(missingWarn) > 0 {
		return Check{Name: "config.secrets", Category: "config", Status: StatusWarn, Detail: "unset optional secrets: " + strings.Join(missingWarn, ", ")}
	}
	return Check{Name: "config.secrets", Category: "config", Status: StatusPass, Detail: "all configured secrets present"}
}

func checkDiskSpace(deps Deps) []Check {
	paths := collectUniqueDiskPaths(deps)
	if len(paths) == 0 {
		return []Check{{Name: "disk.usage", Category: "disk", Status: StatusSkip, Detail: "no data paths configured"}}
	}
	out := make([]Check, 0, len(paths)*2)
	for i := range paths {
		out = append(out, checkOneDiskPath(paths[i])...)
	}
	return out
}

func collectUniqueDiskPaths(deps Deps) []string {
	if deps.Cfg == nil {
		return nil
	}
	raw := make([]string, 0, len(deps.Cfg.DataPartitions)+2)
	raw = append(raw, deps.Cfg.DataDir)
	raw = append(raw, deps.Cfg.DataPartitions...)
	if deps.Cfg.LogSpillDir != "" {
		raw = append(raw, deps.Cfg.LogSpillDir)
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for i := range raw {
		p := strings.TrimSpace(raw[i])
		if p == "" {
			continue
		}
		clean := filepath.Clean(p)
		if !seen[clean] {
			seen[clean] = true
			out = append(out, clean)
		}
	}
	return out
}

func checkOneDiskPath(path string) []Check {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return []Check{{Name: "disk:" + path, Category: "disk", Status: StatusFail, Detail: fmt.Sprintf("statfs failed: %v", err)}}
	}
	var out []Check
	if st.Blocks > 0 {
		usedPct := 100.0 * float64(st.Blocks-st.Bavail) / float64(st.Blocks)
		freeGB := float64(st.Bavail) * float64(st.Bsize) / (1024 * 1024 * 1024)
		out = append(out, Check{
			Name:     "disk.space:" + path,
			Category: "disk",
			Status:   usageStatus(usedPct),
			Detail:   fmt.Sprintf("%.1f%% used (%.1f GiB free)", usedPct, freeGB),
		})
	}
	if st.Files > 0 {
		inodePct := 100.0 * float64(st.Files-st.Ffree) / float64(st.Files)
		out = append(out, Check{
			Name:     "disk.inodes:" + path,
			Category: "disk",
			Status:   usageStatus(inodePct),
			Detail:   fmt.Sprintf("%.1f%% used (%d free)", inodePct, st.Ffree),
		})
	}
	return out
}

func usageStatus(pct float64) string {
	if pct >= diskFailPct {
		return StatusFail
	}
	if pct >= diskWarnPct {
		return StatusWarn
	}
	return StatusPass
}

func checkMariaDB(ctx context.Context, deps Deps, timeout time.Duration) []Check {
	if deps.DB == nil {
		return []Check{{Name: "mariadb.ping", Category: "mariadb", Status: StatusSkip, Detail: "database handle not provided"}}
	}
	qctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ping := checkMariaDBPing(qctx, deps.DB)
	out := []Check{ping}
	if ping.Status == StatusFail {
		return out
	}
	out = append(out, checkMariaDBSchema(qctx, deps.DB, deps.ExpectedSchemaVersion))
	out = append(out, checkMariaDBLocks(qctx, deps.DB))
	return out
}

func checkMariaDBPing(ctx context.Context, db *sql.DB) Check {
	start := time.Now()
	if err := db.PingContext(ctx); err != nil {
		return Check{Name: "mariadb.ping", Category: "mariadb", Status: StatusFail, Detail: err.Error(), LatencyMS: time.Since(start).Milliseconds()}
	}
	lat := time.Since(start).Milliseconds()
	var ver string
	if err := db.QueryRowContext(ctx, `SELECT VERSION()`).Scan(&ver); err != nil {
		return Check{Name: "mariadb.ping", Category: "mariadb", Status: StatusWarn, Detail: fmt.Sprintf("ping ok but version query failed: %v", err), LatencyMS: lat}
	}
	return Check{Name: "mariadb.ping", Category: "mariadb", Status: StatusPass, Detail: ver, LatencyMS: lat}
}

func checkMariaDBSchema(ctx context.Context, db *sql.DB, expected int) Check {
	var maxVer sql.NullInt64
	var applied int64
	err := db.QueryRowContext(ctx, `SELECT MAX(version), COUNT(*) FROM schema_migrations`).Scan(&maxVer, &applied)
	if err != nil {
		return Check{Name: "mariadb.schema", Category: "mariadb", Status: StatusFail, Detail: fmt.Sprintf("schema_migrations read failed: %v", err)}
	}
	got := int(maxVer.Int64)
	if expected > 0 && got != expected {
		st := StatusWarn
		if got < expected {
			st = StatusFail
		}
		return Check{
			Name:     "mariadb.schema",
			Category: "mariadb",
			Status:   st,
			Detail:   fmt.Sprintf("applied=%d expected=%d (migrations=%d)", got, expected, applied),
		}
	}
	return Check{Name: "mariadb.schema", Category: "mariadb", Status: StatusPass, Detail: fmt.Sprintf("version=%d (%d migrations)", got, applied)}
}

func checkMariaDBLocks(ctx context.Context, db *sql.DB) Check {
	var waiting int
	err := db.QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE STATE LIKE '%lock%' OR STATE LIKE 'Waiting for%'`,
	).Scan(&waiting)
	if errors.Is(err, sql.ErrNoRows) {
		waiting = 0
		err = nil
	}
	if err != nil {
		return Check{Name: "mariadb.locks", Category: "mariadb", Status: StatusWarn, Detail: fmt.Sprintf("processlist check unavailable: %v", err)}
	}
	var threadsName string
	var threads int
	if tErr := db.QueryRowContext(ctx, `SHOW GLOBAL STATUS LIKE 'Threads_running'`).Scan(&threadsName, &threads); tErr != nil {
		threads = -1
	}
	detail := fmt.Sprintf("waiting_locks=%d", waiting)
	if threads >= 0 {
		detail = fmt.Sprintf("waiting_locks=%d threads_running=%d", waiting, threads)
	}
	if waiting > 20 {
		return Check{Name: "mariadb.locks", Category: "mariadb", Status: StatusFail, Detail: detail}
	}
	if waiting > 5 {
		return Check{Name: "mariadb.locks", Category: "mariadb", Status: StatusWarn, Detail: detail}
	}
	return Check{Name: "mariadb.locks", Category: "mariadb", Status: StatusPass, Detail: detail}
}
