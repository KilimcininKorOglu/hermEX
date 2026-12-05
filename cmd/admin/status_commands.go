package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/logging"
)

var statusCommands = []command{
	{
		name:    "status",
		note:    "probe live daemon health endpoints and show service status",
		minArgs: 0, maxArgs: 0,
		run: runStatus,
	},
	{
		name:    "tail-logs",
		args:    "[options]...",
		note:    "query recent centralized MariaDB logs: --subsystem, --event, --limit",
		minArgs: 1, maxArgs: 0,
		run: runTailLogs,
	},
	{
		name:    "list-mail-reports",
		args:    "[options]...",
		note:    "list DMARC and TLS aggregate / failure reports: --kind, --domain, --limit, --summary",
		minArgs: 1, maxArgs: 0,
		run: runListMailReports,
	},
}

func init() {
	commands = append(commands, statusCommands...)
}

type daemonHealthStatus struct {
	Version string            `json:"version"`
	Uptime  int64             `json:"uptime_seconds"`
	OK      bool              `json:"ok"`
	Checks  map[string]string `json:"checks"`
}

func formatUptime(sec int64) string {
	if sec < 60 {
		return fmt.Sprintf("%ds", sec)
	}
	if sec < 3600 {
		return fmt.Sprintf("%dm %ds", sec/60, sec%60)
	}
	return fmt.Sprintf("%dh %dm", sec/3600, (sec%3600)/60)
}

func probeTarget(client *http.Client, target directory.HealthTarget) (status, latency, version, uptime, errMsg string) {
	start := time.Now()
	resp, err := client.Get(target.URL)
	lat := time.Since(start).Milliseconds()
	latency = fmt.Sprintf("%dms", lat)
	if err != nil {
		return "Down", latency, "-", "-", err.Error()
	}
	defer closeLogged("health response", resp.Body)
	var hs daemonHealthStatus
	if decErr := json.NewDecoder(resp.Body).Decode(&hs); decErr != nil {
		return "Degraded", latency, "-", "-", fmt.Sprintf("HTTP %d (invalid JSON)", resp.StatusCode)
	}
	st := "Up"
	if resp.StatusCode != http.StatusOK || !hs.OK {
		st = "Degraded"
	}
	return st, latency, hs.Version, formatUptime(hs.Uptime), ""
}

func healthURLFromAddr(addr string) string {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return ""
	}
	if strings.HasPrefix(trimmed, "http://") || strings.HasPrefix(trimmed, "https://") {
		if strings.HasSuffix(trimmed, "/healthz") {
			return trimmed
		}
		return strings.TrimRight(trimmed, "/") + "/healthz"
	}
	if strings.HasPrefix(trimmed, ":") {
		trimmed = "127.0.0.1" + trimmed
	}
	return "http://" + trimmed + "/healthz"
}

func targetsFromHealthAddrs(addrs map[string]string) []directory.HealthTarget {
	names := make([]string, 0, len(addrs))
	for name := range addrs {
		names = append(names, name)
	}
	slices.Sort(names)
	targets := make([]directory.HealthTarget, 0, len(names))
	for idx := range names {
		name := names[idx]
		u := healthURLFromAddr(addrs[name])
		if u != "" {
			targets = append(targets, directory.HealthTarget{Name: name, URL: u})
		}
	}
	return targets
}

func resolveStatusTargets(dir *directory.SQLDirectory, cfg *config.Config) ([]directory.HealthTarget, error) {
	targets, err := dir.ListHealthTargets()
	if err != nil || len(targets) > 0 || cfg == nil || len(cfg.HealthAddrs) == 0 {
		return targets, err
	}
	return targetsFromHealthAddrs(cfg.HealthAddrs), nil
}

func runStatus(c *cmdContext) {
	targets, err := resolveStatusTargets(c.dir, c.cfg)
	if err != nil {
		log.Fatalf("hermex-admin: status: %v", err)
	}
	if len(targets) == 0 {
		outln("no health targets configured in directory")
		return
	}
	client := &http.Client{Timeout: 3 * time.Second}
	failed := reportStatusTable(client, targets)
	if failed > 0 {
		if err := outputErr(); err != nil {
			log.Printf("hermex-admin: status output: %v", err)
		}
		os.Exit(1)
	}
}

func reportStatusTable(client *http.Client, targets []directory.HealthTarget) int {
	outf("%-15s %-10s %-10s %-15s %-12s %s\n", "TARGET", "STATUS", "LATENCY", "VERSION", "UPTIME", "URL")
	failed := 0
	for idx := range targets {
		t := targets[idx]
		st, lat, ver, upt, reason := probeTarget(client, t)
		if st != "Up" {
			failed++
		}
		if reason != "" {
			outf("%-15s %-10s %-10s %-15s %-12s %s (%s)\n", t.Name, st, lat, ver, upt, t.URL, reason)
		} else {
			outf("%-15s %-10s %-10s %-15s %-12s %s\n", t.Name, st, lat, ver, upt, t.URL)
		}
	}
	return failed
}

func parseTailLogsFlags(args []string, sub, event *string, limit *int64) error {
	for idx := range args {
		a := args[idx]
		switch {
		case strings.HasPrefix(a, "--subsystem="):
			*sub = strings.TrimPrefix(a, "--subsystem=")
		case strings.HasPrefix(a, "--event="):
			*event = strings.TrimPrefix(a, "--event=")
		case strings.HasPrefix(a, "--limit="):
			n, err := strconv.ParseInt(strings.TrimPrefix(a, "--limit="), 10, 64)
			if err != nil || n < 1 {
				return fmt.Errorf("invalid limit %q", a)
			}
			*limit = n
		default:
			return fmt.Errorf("unknown option %q", a)
		}
	}
	return nil
}

func runTailLogs(c *cmdContext) {
	dsn := c.cfg.LogDSN()
	if dsn == "" {
		log.Fatal("hermex-admin: tail-logs: central log DSN disabled or not configured")
	}
	subsystem := ""
	event := ""
	limit := int64(50)
	if len(c.args) > 1 {
		if err := parseTailLogsFlags(c.args[1:], &subsystem, &event, &limit); err != nil {
			log.Fatalf("hermex-admin: tail-logs: %v", err)
		}
	}
	reader, err := logging.NewReader(dsn)
	if err != nil {
		log.Fatalf("hermex-admin: tail-logs: open log reader: %v", err)
	}
	defer closeLogged("log reader", reader)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var entries []logging.LogEntry
	if event != "" {
		entries, err = reader.RecentByEvent(ctx, event, limit)
	} else {
		entries, err = reader.Recent(ctx, subsystem, limit)
	}
	if err != nil {
		log.Fatalf("hermex-admin: tail-logs: fetch logs: %v", err)
	}
	if len(entries) == 0 {
		outln("no log entries matched filter")
		return
	}
	outf("%-20s %-10s %-10s %-25s %-20s %s\n", "TIME (UTC)", "SUBSYSTEM", "LEVEL", "EVENT", "USER", "ERROR/DETAILS")
	for idx := range entries {
		e := entries[idx]
		outf("%-20s %-10s %-10s %-25s %-20s %s\n",
			e.Time.UTC().Format("2006-01-02 15:04:05"),
			e.Subsystem, e.Level, e.Name, e.User, e.Err)
	}
}

func parseMailReportsFlags(args []string, kind, domain *string, limit *int, summary *bool) error {
	for idx := range args {
		a := args[idx]
		switch {
		case a == "--summary":
			*summary = true
		case strings.HasPrefix(a, "--kind="):
			*kind = strings.ToLower(strings.TrimPrefix(a, "--kind="))
		case strings.HasPrefix(a, "--domain="):
			*domain = strings.TrimPrefix(a, "--domain=")
		case strings.HasPrefix(a, "--limit="):
			n, err := strconv.Atoi(strings.TrimPrefix(a, "--limit="))
			if err != nil || n < 1 {
				return fmt.Errorf("invalid limit %q", a)
			}
			*limit = n
		default:
			return fmt.Errorf("unknown option %q", a)
		}
	}
	return nil
}

func printReportListings(kind string, reps []directory.ReportListing) {
	if len(reps) == 0 {
		outf("no %s reports found\n", kind)
		return
	}
	outf("%-8s %-20s %-20s %-25s %-10s %s\n", "ID", "DOMAIN", "REPORTER", "REPORT-ID", "TOTAL", "FAILED")
	for idx := range reps {
		r := reps[idx]
		outf("%-8d %-20s %-20s %-25s %-10d %d\n", r.ID, r.Domain, r.OrgName, r.ReportID, r.Total, r.Failed)
	}
}

func printDMARCFailures(fails []directory.DMARCFailure) {
	if len(fails) == 0 {
		outln("no DMARC failure reports found")
		return
	}
	outf("%-8s %-20s %-18s %-25s %-20s %s\n", "ID", "DOMAIN", "SOURCE IP", "AUTH FAILURE", "MAIL FROM", "DKIM DOMAIN")
	for idx := range fails {
		f := fails[idx]
		outf("%-8d %-20s %-18s %-25s %-20s %s\n", f.ID, f.Domain, f.SourceIP, f.AuthFailure, f.OriginalMailFrom, f.DKIMDomain)
	}
}

func runListMailReports(c *cmdContext) {
	kind := "dmarc"
	domain := ""
	limit := 50
	summary := false
	if len(c.args) > 1 {
		if err := parseMailReportsFlags(c.args[1:], &kind, &domain, &limit, &summary); err != nil {
			log.Fatalf("hermex-admin: list-mail-reports: %v", err)
		}
	}
	filter := directory.ReportFilter{All: true, Limit: limit}
	if domain != "" {
		domID, err := resolveDomainID(c.dir, domain)
		if err != nil {
			log.Fatalf("hermex-admin: list-mail-reports: %v", err)
		}
		filter.All = false
		filter.DomainIDs = []int64{domID}
	}
	if summary {
		printMailReportSummary(c.dir, kind, filter)
		return
	}
	printMailReportsByKind(c.dir, kind, filter)
}

func printMailReportSummary(dir *directory.SQLDirectory, kind string, filter directory.ReportFilter) {
	switch kind {
	case "dmarc":
		s, err := dir.DMARCSummary(filter)
		if err != nil {
			log.Fatalf("hermex-admin: list-mail-reports dmarc summary: %v", err)
		}
		printDMARCSummaryTable(s)
	case "tlsrpt":
		s, err := dir.TLSSummary(filter)
		if err != nil {
			log.Fatalf("hermex-admin: list-mail-reports tlsrpt summary: %v", err)
		}
		printTLSSummaryTable(s)
	default:
		log.Fatalf("hermex-admin: list-mail-reports: --summary supports dmarc or tlsrpt")
	}
}

func printDMARCSummaryTable(rows []directory.DMARCSourceSummary) {
	if len(rows) == 0 {
		outln("no DMARC summary data found")
		return
	}
	outf("%-20s %-20s %-16s %-7s %-6s %-6s %-6s %-6s %s\n",
		"DOMAIN", "HEADER-FROM", "SOURCE-IP", "MSGS", "DKIM", "SPF", "DMARC", "QUAR", "REJ")
	for idx := range rows {
		r := rows[idx]
		outf("%-20s %-20s %-16s %-7d %-6d %-6d %-6d %-6d %d\n",
			r.Domain, r.HeaderFrom, r.SourceIP, r.Messages, r.DKIMPass, r.SPFPass, r.DMARCPass, r.Quarantined, r.Rejected)
	}
}

func printTLSSummaryTable(rows []directory.TLSPolicySummary) {
	if len(rows) == 0 {
		outln("no TLS-RPT summary data found")
		return
	}
	outf("%-20s %-20s %-10s %-25s %-8s %s\n",
		"DOMAIN", "POLICY-DOMAIN", "TYPE", "MX-HOST", "SUCCESS", "FAILURE")
	for idx := range rows {
		r := rows[idx]
		outf("%-20s %-20s %-10s %-25s %-8d %d\n",
			r.Domain, r.PolicyDomain, r.PolicyType, r.MXHost, r.Success, r.Failure)
	}
}

func printMailReportsByKind(dir *directory.SQLDirectory, kind string, filter directory.ReportFilter) {
	switch kind {
	case "dmarc":
		reps, err := dir.ListDMARCReports(filter)
		if err != nil {
			log.Fatalf("hermex-admin: list-mail-reports dmarc: %v", err)
		}
		printReportListings("DMARC", reps)
	case "tlsrpt":
		reps, err := dir.ListTLSReports(filter)
		if err != nil {
			log.Fatalf("hermex-admin: list-mail-reports tlsrpt: %v", err)
		}
		printReportListings("TLS-RPT", reps)
	case "failure":
		fails, err := dir.ListDMARCFailures(filter)
		if err != nil {
			log.Fatalf("hermex-admin: list-mail-reports failure: %v", err)
		}
		printDMARCFailures(fails)
	default:
		log.Fatalf("hermex-admin: list-mail-reports: unknown kind %q (must be dmarc, tlsrpt, or failure)", kind)
	}
}
