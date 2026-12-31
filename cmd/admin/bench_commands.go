package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"hermex/internal/bench"
	"hermex/internal/directory"
)

var benchCommands = []command{
	{
		name:    "bench",
		args:    "[--profile=P] [--protocols=LIST] [--workers=N] [--duration=D] [--http-url=U] [--smtp-addr=A] [--imap-addr=A] [--user=U] [--password-env=VAR] [--confirm-target] [--allow-write] [--allow-local-io] [--save] [--format=text|json] [--strict]",
		note:    "run the built-in load and capacity planner across SMTP/IMAP/JMAP/EAS/EWS/Webmail",
		minArgs: 1, maxArgs: 16,
		run: runAdminBench,
	},
	{
		name:    "list-bench-runs",
		args:    "[limit]",
		note:    "list persisted hermex-bench capacity reports as JSON",
		minArgs: 1, maxArgs: 2,
		run: runListBenchRunsCLI,
	},
	{
		name:    "show-bench-run",
		args:    "<id>",
		note:    "print one persisted hermex-bench report as JSON",
		minArgs: 2, maxArgs: 2,
		run: runShowBenchRunCLI,
	},
	{
		name:    "delete-bench-run",
		args:    "<id>",
		note:    "delete one persisted hermex-bench report",
		minArgs: 2, maxArgs: 2,
		run: runDeleteBenchRunCLI,
	},
}

func init() {
	commands = append(commands, benchCommands...)
}

type adminBenchCLIOpts struct {
	cfg    bench.Config
	format string
	save   bool
	strict bool
}

func parseAdminBenchArgs(args []string) (adminBenchCLIOpts, error) {
	out := adminBenchCLIOpts{
		format: "text",
		cfg:    bench.Config{Profile: bench.ProfileSmoke},
	}
	for _, arg := range args {
		if applyAdminBenchBool(arg, &out) {
			continue
		}
		matched, err := applyAdminBenchValue(arg, &out)
		if err != nil {
			return adminBenchCLIOpts{}, err
		}
		if !matched {
			return adminBenchCLIOpts{}, fmt.Errorf("unknown flag %q", arg)
		}
	}
	if out.format != "text" && out.format != "json" {
		return adminBenchCLIOpts{}, fmt.Errorf("invalid --format %q", out.format)
	}
	return out, nil
}

func applyAdminBenchBool(arg string, dst *adminBenchCLIOpts) bool {
	switch arg {
	case "--insecure":
		dst.cfg.Insecure = true
	case "--confirm-target":
		dst.cfg.ConfirmTarget = true
	case "--allow-write":
		dst.cfg.AllowWrite = true
	case "--allow-local-io":
		dst.cfg.AllowLocalIO = true
	case "--save":
		dst.save = true
	case "--strict":
		dst.strict = true
	default:
		return false
	}
	return true
}

func applyAdminBenchValue(arg string, dst *adminBenchCLIOpts) (bool, error) {
	k, v, ok := strings.Cut(arg, "=")
	if !ok {
		return false, nil
	}
	switch k {
	case "--profile":
		dst.cfg.Profile = v
	case "--protocols":
		dst.cfg.Protocols = strings.Split(v, ",")
	case "--workers":
		n, err := strconv.Atoi(v)
		if err != nil {
			return true, fmt.Errorf("invalid --workers %q", v)
		}
		dst.cfg.Workers = n
	case "--duration":
		d, err := time.ParseDuration(v)
		if err != nil {
			return true, fmt.Errorf("invalid --duration %q", v)
		}
		dst.cfg.Duration = d
	case "--rps":
		n, err := strconv.Atoi(v)
		if err != nil {
			return true, fmt.Errorf("invalid --rps %q", v)
		}
		dst.cfg.RPS = n
	default:
		return applyAdminBenchTargetValue(k, v, dst)
	}
	return true, nil
}

func applyAdminBenchTargetValue(k, v string, dst *adminBenchCLIOpts) (bool, error) {
	if k == "--password-env" {
		dst.cfg.Password = os.Getenv(v)
		return true, nil
	}
	if k == "--metrics-urls" {
		dst.cfg.MetricsURLs = strings.Split(v, ",")
		return true, nil
	}
	if k == "--format" {
		dst.format = strings.ToLower(strings.TrimSpace(v))
		return true, nil
	}
	fields := map[string]*string{
		"--http-url":         &dst.cfg.HTTPURL,
		"--smtp-addr":        &dst.cfg.SMTPAddr,
		"--imap-addr":        &dst.cfg.IMAPAddr,
		"--user":             &dst.cfg.User,
		"--from":             &dst.cfg.From,
		"--to":               &dst.cfg.To,
		"--sqlite-bench-dir": &dst.cfg.LocalSQLiteDir,
	}
	target, ok := fields[k]
	if !ok {
		return false, nil
	}
	*target = v
	return true, nil
}

func runAdminBench(c *cmdContext) {
	opt, err := parseAdminBenchArgs(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: bench: %v", err)
	}
	if len(opt.cfg.MetricsURLs) == 0 {
		opt.cfg.MetricsURLs = deriveAdminMetricsURLs(c.dir)
	}
	if opt.cfg.AllowLocalIO && strings.TrimSpace(opt.cfg.LocalSQLiteDir) == "" {
		opt.cfg.LocalSQLiteDir = c.cfg.DataDir
	}
	rep, err := bench.Run(context.Background(), opt.cfg, bench.Deps{DB: c.db})
	if err != nil {
		log.Fatalf("hermex-admin: bench: %v", err)
	}
	if opt.save {
		saveAdminBenchRun(c, rep)
	}
	if opt.format == "json" {
		printReloadJSON(rep)
	} else {
		outln(bench.FormatText(rep))
	}
	if code := bench.ExitCode(rep, opt.strict); code != 0 {
		os.Exit(code)
	}
}

func deriveAdminMetricsURLs(dir *directory.SQLDirectory) []string {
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

func saveAdminBenchRun(c *cmdContext, rep bench.Report) {
	protoJSON, err := json.Marshal(rep.Protocols)
	if err != nil {
		log.Fatalf("hermex-admin: bench: %v", err)
	}
	repJSON, err := json.Marshal(rep)
	if err != nil {
		log.Fatalf("hermex-admin: bench: %v", err)
	}
	if _, err := c.dir.CreateBenchRun(directory.BenchRun{
		RunID: rep.RunID, Profile: rep.Profile, TargetSummary: rep.TargetSummary,
		ProtocolsJSON: string(protoJSON), Workers: rep.Workers, DurationMS: rep.DurationMS,
		AllowWrite: rep.AllowWrite, Status: rep.Status, Verdict: rep.Verdict.Status,
		NodeID: c.cfg.NodeIDValue(), CreatedBy: "cli", StartedAt: rep.StartedAt,
		FinishedAt: rep.FinishedAt, ReportJSON: string(repJSON),
	}); err != nil {
		log.Fatalf("hermex-admin: bench save: %v", err)
	}
}

func runListBenchRunsCLI(c *cmdContext) {
	limit := 50
	if len(c.args) == 2 {
		n, err := strconv.Atoi(c.args[1])
		if err != nil || n < 1 || n > 200 {
			log.Fatalf("hermex-admin: invalid limit %q", c.args[1])
		}
		limit = n
	}
	runs, err := c.dir.ListBenchRuns(limit)
	if err != nil {
		log.Fatalf("hermex-admin: %v", err)
	}
	if runs == nil {
		runs = []directory.BenchRun{}
	}
	printReloadJSON(runs)
}

func runShowBenchRunCLI(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: invalid bench run id %q", c.args[1])
	}
	run, ok, err := c.dir.GetBenchRun(id)
	if err != nil {
		log.Fatalf("hermex-admin: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: bench run %d not found", id)
	}
	printReloadJSON(run)
}

func runDeleteBenchRunCLI(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: invalid bench run id %q", c.args[1])
	}
	ok, err := c.dir.DeleteBenchRun(id)
	if err != nil {
		log.Fatalf("hermex-admin: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: bench run %d not found", id)
	}
	printReloadJSON(map[string]any{"deleted": true, "id": id})
}
