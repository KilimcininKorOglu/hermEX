// Command hermex-bench runs safe-by-default load profiles across SMTP, IMAP,
// JMAP, EAS, EWS, and Webmail while sampling MariaDB IOPS/locks and objectstore
// SQLite lock contention metrics.
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	_ "github.com/go-sql-driver/mysql"

	"hermex/internal/bench"
	"hermex/internal/config"
	"hermex/internal/directory"
)

type cliOptions struct {
	configPath   string
	format       string
	passwordEnv  string
	save         bool
	strict       bool
	listRuns     bool
	benchCfg     bench.Config
	protocolsRaw string
	metricsRaw   string
}

func main() {
	code := runCLI(os.Args[1:], os.Stdout, os.Stderr)
	os.Exit(code)
}

func parseCLIOptions(args []string, stderr io.Writer) (cliOptions, error) {
	fs := flag.NewFlagSet("hermex-bench", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var opt cliOptions
	fs.StringVar(&opt.configPath, "config", "", "optional path to config.json for MariaDB IOPS, health targets, and --save")
	fs.StringVar(&opt.benchCfg.Profile, "profile", bench.ProfileSmoke, "load profile: smoke, small, medium, large, custom")
	fs.StringVar(&opt.protocolsRaw, "protocols", "", "comma-separated protocols (default: smtp,imap,jmap,eas,ews,webmail)")
	fs.IntVar(&opt.benchCfg.Workers, "workers", 0, "workers per protocol (0 uses profile default)")
	fs.DurationVar(&opt.benchCfg.Duration, "duration", 0, "run duration (0 uses profile default)")
	fs.IntVar(&opt.benchCfg.RPS, "rps", 0, "global target RPS cap (0 = uncapped)")
	fs.StringVar(&opt.benchCfg.HTTPURL, "http-url", "", "base HTTP/HTTPS URL for jmap, eas, ews, and webmail")
	fs.StringVar(&opt.benchCfg.SMTPAddr, "smtp-addr", "", "host:port (or smtp://, smtps://) for SMTP")
	fs.StringVar(&opt.benchCfg.IMAPAddr, "imap-addr", "", "host:port (or imap://, imaps://) for IMAP")
	fs.StringVar(&opt.benchCfg.User, "user", "", "test account username/email")
	fs.StringVar(&opt.benchCfg.Password, "password", "", "test account password (prefer --password-env)")
	fs.StringVar(&opt.passwordEnv, "password-env", "", "environment variable holding the test account password")
	fs.StringVar(&opt.benchCfg.From, "from", "", "sender address for --allow-write SMTP DATA mode")
	fs.StringVar(&opt.benchCfg.To, "to", "", "recipient address for --allow-write SMTP DATA mode")
	fs.BoolVar(&opt.benchCfg.Insecure, "insecure", false, "skip TLS certificate verification for self-signed test targets")
	fs.BoolVar(&opt.benchCfg.ConfirmTarget, "confirm-target", false, "allow non-loopback target hosts")
	fs.BoolVar(&opt.benchCfg.AllowWrite, "allow-write", false, "enable mutating operations such as SMTP DATA")
	fs.BoolVar(&opt.benchCfg.AllowLocalIO, "allow-local-io", false, "allow isolated temporary SQLite micro-benchmark")
	fs.StringVar(&opt.benchCfg.LocalSQLiteDir, "sqlite-bench-dir", "", "parent dir for temporary SQLite contention probe (needs --allow-local-io)")
	fs.StringVar(&opt.metricsRaw, "metrics-urls", "", "comma-separated daemon /metrics URLs for SQLite lock deltas")
	fs.StringVar(&opt.format, "format", "text", "output format: text or json")
	fs.BoolVar(&opt.save, "save", false, "persist sanitized report to bench_runs (requires -config)")
	fs.BoolVar(&opt.strict, "strict", false, "exit nonzero on warn or saturated verdicts")
	fs.BoolVar(&opt.listRuns, "list-runs", false, "list recent persisted bench_runs (requires -config)")
	if err := fs.Parse(args); err != nil {
		return cliOptions{}, err
	}
	if err := finalizeCLIOptions(&opt, stderr); err != nil {
		return cliOptions{}, err
	}
	return opt, nil
}

func finalizeCLIOptions(opt *cliOptions, stderr io.Writer) error {
	if err := applyCLIPassword(opt, stderr); err != nil {
		return err
	}
	if opt.protocolsRaw != "" {
		opt.benchCfg.Protocols = strings.Split(opt.protocolsRaw, ",")
	}
	opt.benchCfg.MetricsURLs = splitCSVNonEmpty(opt.metricsRaw)
	fmtMode := strings.ToLower(strings.TrimSpace(opt.format))
	if fmtMode != "text" && fmtMode != "json" {
		return fmt.Errorf("invalid --format %q (want text or json)", opt.format)
	}
	opt.format = fmtMode
	if (opt.save || opt.listRuns) && strings.TrimSpace(opt.configPath) == "" {
		return fmt.Errorf("--save and --list-runs require -config")
	}
	return nil
}

func applyCLIPassword(opt *cliOptions, stderr io.Writer) error {
	if opt.passwordEnv != "" {
		opt.benchCfg.Password = os.Getenv(opt.passwordEnv)
		return nil
	}
	if opt.benchCfg.Password == "" {
		return nil
	}
	_, err := fmt.Fprintln(stderr, "hermex-bench: warning: prefer --password-env over --password")
	return err
}

func splitCSVNonEmpty(raw string) []string {
	if raw == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if s := strings.TrimSpace(part); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func runCLI(args []string, stdout, stderr io.Writer) int {
	opt, err := parseCLIOptions(args, stderr)
	if err != nil {
		writeLine(stderr, "hermex-bench: "+err.Error())
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	db, dir, nodeID, closeFn, err := openOptionalDir(opt.configPath)
	if err != nil {
		writeLine(stderr, "hermex-bench: "+err.Error())
		return 1
	}
	defer closeFn()

	if opt.listRuns {
		return handleListRuns(dir, opt.format, stdout, stderr)
	}
	if dir != nil && len(opt.benchCfg.MetricsURLs) == 0 {
		opt.benchCfg.MetricsURLs = deriveMetricsURLs(dir)
	}
	rep, err := bench.Run(ctx, opt.benchCfg, bench.Deps{DB: db})
	if err != nil {
		writeLine(stderr, "hermex-bench: "+err.Error())
		return 1
	}
	if opt.save {
		if sErr := saveBenchReport(dir, nodeID, rep); sErr != nil {
			writeLine(stderr, "hermex-bench: save: "+sErr.Error())
			return 1
		}
	}
	if pErr := emitReport(stdout, opt.format, rep); pErr != nil {
		writeLine(stderr, "hermex-bench: output: "+pErr.Error())
		return 1
	}
	return bench.ExitCode(rep, opt.strict)
}

func openOptionalDir(cfgPath string) (*sql.DB, *directory.SQLDirectory, int, func(), error) {
	noop := func() {}
	if strings.TrimSpace(cfgPath) == "" {
		return nil, nil, 0, noop, nil
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, nil, 0, noop, err
	}
	db, err := sql.Open("mysql", cfg.DatabaseDSN)
	if err != nil {
		return nil, nil, 0, noop, err
	}
	dir := directory.NewSQL(db)
	return db, dir, cfg.NodeIDValue(), func() {
		if cErr := db.Close(); cErr != nil {
			writeLine(os.Stderr, "hermex-bench: close db: "+cErr.Error())
		}
	}, nil
}

func deriveMetricsURLs(dir *directory.SQLDirectory) []string {
	targets, err := dir.ListHealthTargets()
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(targets))
	for _, t := range targets {
		if strings.HasSuffix(t.URL, "/healthz") {
			out = append(out, strings.TrimSuffix(t.URL, "/healthz")+"/metrics")
		}
	}
	return out
}

func handleListRuns(dir *directory.SQLDirectory, format string, stdout, stderr io.Writer) int {
	runs, err := dir.ListBenchRuns(50)
	if err != nil {
		writeLine(stderr, "hermex-bench: "+err.Error())
		return 1
	}
	if format == "json" {
		if err := json.NewEncoder(stdout).Encode(runs); err != nil {
			writeLine(stderr, "hermex-bench: "+err.Error())
			return 1
		}
		return 0
	}
	for _, r := range runs {
		writeLine(stdout, fmt.Sprintf("id=%d run=%s profile=%s verdict=%s workers=%d duration=%dms targets=%s",
			r.ID, r.RunID, r.Profile, r.Verdict, r.Workers, r.DurationMS, r.TargetSummary))
	}
	return 0
}

func saveBenchReport(dir *directory.SQLDirectory, nodeID int, rep bench.Report) error {
	protoJSON, err := json.Marshal(rep.Protocols)
	if err != nil {
		return err
	}
	repJSON, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	_, err = dir.CreateBenchRun(directory.BenchRun{
		RunID:         rep.RunID,
		Profile:       rep.Profile,
		TargetSummary: rep.TargetSummary,
		ProtocolsJSON: string(protoJSON),
		Workers:       rep.Workers,
		DurationMS:    rep.DurationMS,
		AllowWrite:    rep.AllowWrite,
		Status:        rep.Status,
		Verdict:       rep.Verdict.Status,
		NodeID:        nodeID,
		CreatedBy:     "hermex-bench",
		StartedAt:     rep.StartedAt,
		FinishedAt:    rep.FinishedAt,
		ReportJSON:    string(repJSON),
	})
	return err
}

func emitReport(stdout io.Writer, format string, rep bench.Report) error {
	if format == "json" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	_, err := io.WriteString(stdout, bench.FormatText(rep))
	return err
}

func writeLine(w io.Writer, s string) {
	if _, err := io.WriteString(w, s+"\n"); err != nil {
		return
	}
}
