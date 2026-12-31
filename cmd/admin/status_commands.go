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
	"sync"
	"time"

	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/health"
	"hermex/internal/logging"
	"hermex/internal/podbridge"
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
		note:    "list DMARC and TLS aggregate / failure reports: --kind, --domain, --limit, --summary, --source-ip, --auth-failure, --dkim-domain, --search",
		minArgs: 1, maxArgs: 0,
		run: runListMailReports,
	},
}

func init() {
	commands = append(commands, statusCommands...)
}

type daemonHealthStatus struct {
	Version    string             `json:"version"`
	Uptime     int64              `json:"uptime_seconds"`
	OK         bool               `json:"ok"`
	DrainState string             `json:"drain_state,omitempty"`
	Reload     *health.ReloadInfo `json:"reload,omitempty"`
	Checks     map[string]string  `json:"checks"`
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
	item := probeTargetDetailed(context.Background(), client, target)
	upStr := "-"
	if item.Status != "Down" && item.Version != "-" {
		upStr = formatUptime(item.Uptime)
	}
	return item.Status, fmt.Sprintf("%dms", item.LatencyMS), item.Version, upStr, item.Err
}

func probeTargetDetailed(ctx context.Context, client *http.Client, target directory.HealthTarget) podbridge.HealthProbeItem {
	item := podbridge.HealthProbeItem{Name: target.Name, URL: target.URL, Version: "-"}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.URL, nil)
	if err != nil {
		item.Status = "Down"
		item.Err = err.Error()
		return item
	}
	start := time.Now()
	resp, err := client.Do(req)
	item.LatencyMS = time.Since(start).Milliseconds()
	if err != nil {
		item.Status = "Down"
		item.Err = err.Error()
		return item
	}
	defer closeLogged("health response", resp.Body)
	var hs daemonHealthStatus
	if decErr := json.NewDecoder(resp.Body).Decode(&hs); decErr != nil {
		item.Status = "Degraded"
		item.Err = fmt.Sprintf("HTTP %d (invalid JSON)", resp.StatusCode)
		return item
	}
	item.Status = classifyDaemonStatus(resp.StatusCode, hs.OK)
	item.DrainState = hs.DrainState
	item.Reload = hs.Reload
	item.Version = hs.Version
	item.Uptime = hs.Uptime
	return item
}

func classifyDaemonStatus(code int, ok bool) string {
	if code == http.StatusOK && ok {
		return "Up"
	}
	return "Degraded"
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
	failed += reportRemotePodsStatus(c)
	if failed > 0 {
		if err := outputErr(); err != nil {
			log.Printf("hermex-admin: status output: %v", err)
		}
		os.Exit(1)
	}
}

type remotePodStatus struct {
	pod  directory.Server
	resp podbridge.HealthResp
	err  error
}

func reportRemotePodsStatus(c *cmdContext) int {
	if c == nil || c.bridge == nil || c.dir == nil || c.cfg == nil {
		return 0
	}
	servers, err := c.dir.ListServers()
	if err != nil {
		outf("\ncould not list cluster pods: %v\n", err)
		return 1
	}
	remotes := filterEnabledRemotePods(servers, c.cfg.NodeIDValue())
	if len(remotes) == 0 {
		return 0
	}
	results := probeRemotePodsCLI(c.bridge, remotes)
	failed := 0
	for i := range results {
		failed += printRemotePodStatus(results[i])
	}
	return failed
}

func filterEnabledRemotePods(servers []directory.Server, localNodeID int) []directory.Server {
	var remotes []directory.Server
	for i := range servers {
		srv := servers[i]
		if srv.Enabled && srv.ID != localNodeID {
			remotes = append(remotes, srv)
		}
	}
	return remotes
}

func probeRemotePodsCLI(bridge *podbridge.Client, remotes []directory.Server) []remotePodStatus {
	results := make([]remotePodStatus, len(remotes))
	var wg sync.WaitGroup
	for i := range remotes {
		wg.Add(1)
		go func(idx int, pod directory.Server) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			resp, err := bridge.AdminHealth(ctx, pod.ID)
			results[idx] = remotePodStatus{pod: pod, resp: resp, err: err}
		}(i, remotes[i])
	}
	wg.Wait()
	return results
}

func printRemotePodStatus(res remotePodStatus) int {
	outf("\nPod #%d (%s):\n", res.pod.ID, res.pod.Name)
	outf("%-15s %-10s %-10s %-15s %-12s %s\n", "TARGET", "STATUS", "LATENCY", "VERSION", "UPTIME", "URL")
	if res.err != nil {
		outf("%-15s %-10s %-10s %-15s %-12s %s (%v)\n", res.pod.Name, "Down", "-", "-", "-", res.pod.InternalHTTPURL, res.err)
		return 1
	}
	failed := 0
	for i := range res.resp.Results {
		it := res.resp.Results[i]
		if it.Status != "Up" {
			failed++
		}
		printHealthItemRow(it)
	}
	return failed
}

func printHealthItemRow(it podbridge.HealthProbeItem) {
	lat := fmt.Sprintf("%dms", it.LatencyMS)
	upt := formatUptime(it.Uptime)
	if it.Status == "Down" {
		upt = "-"
	}
	stLabel := formatDrainStatusLabel(it.Status, it.DrainState)
	if it.Err != "" {
		outf("%-15s %-18s %-10s %-15s %-12s %s (%s)\n", it.Name, stLabel, lat, it.Version, upt, it.URL, it.Err)
		return
	}
	outf("%-15s %-18s %-10s %-15s %-12s %s\n", it.Name, stLabel, lat, it.Version, upt, it.URL)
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

type mailReportsCLIOpts struct {
	kind        string
	domain      string
	limit       int
	summary     bool
	sourceIP    string
	authFailure string
	dkimDomain  string
	search      string
}

func parseMailReportsFlags(args []string, kind, domain *string, limit *int, summary *bool) error {
	o, err := parseMailReportsOpts(args)
	if err != nil {
		return err
	}
	*kind, *domain, *limit, *summary = o.kind, o.domain, o.limit, o.summary
	return nil
}

func parseMailReportsOpts(args []string) (mailReportsCLIOpts, error) {
	o := mailReportsCLIOpts{kind: "dmarc", limit: 50}
	for idx := range args {
		if err := applyMailReportFlag(&o, args[idx]); err != nil {
			return o, err
		}
	}
	return o, nil
}

func applyMailReportFlag(o *mailReportsCLIOpts, a string) error {
	if handled := applyMailReportFilterFlag(o, a); handled {
		return nil
	}
	switch {
	case a == "--summary":
		o.summary = true
	case strings.HasPrefix(a, "--kind="):
		o.kind = strings.ToLower(strings.TrimPrefix(a, "--kind="))
	case strings.HasPrefix(a, "--domain="):
		o.domain = strings.TrimPrefix(a, "--domain=")
	case strings.HasPrefix(a, "--limit="):
		n, err := strconv.Atoi(strings.TrimPrefix(a, "--limit="))
		if err != nil || n < 1 {
			return fmt.Errorf("invalid limit %q", a)
		}
		o.limit = n
	default:
		return fmt.Errorf("unknown option %q", a)
	}
	return nil
}

func applyMailReportFilterFlag(o *mailReportsCLIOpts, a string) bool {
	switch {
	case strings.HasPrefix(a, "--source-ip="):
		o.sourceIP = strings.TrimPrefix(a, "--source-ip=")
	case strings.HasPrefix(a, "--auth-failure="):
		o.authFailure = strings.TrimPrefix(a, "--auth-failure=")
	case strings.HasPrefix(a, "--dkim-domain="):
		o.dkimDomain = strings.TrimPrefix(a, "--dkim-domain=")
	case strings.HasPrefix(a, "--search="):
		o.search = strings.TrimPrefix(a, "--search=")
	default:
		return false
	}
	return true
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
	opts, err := parseMailReportsOpts(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: list-mail-reports: %v", err)
	}
	filter := directory.ReportFilter{All: true, Limit: opts.limit}
	if opts.domain != "" {
		domID, rErr := resolveDomainID(c.dir, opts.domain)
		if rErr != nil {
			log.Fatalf("hermex-admin: list-mail-reports: %v", rErr)
		}
		filter.All = false
		filter.DomainIDs = []int64{domID}
	}
	ff := directory.DMARCFailureFilter{
		ReportFilter: filter,
		SourceIP:     opts.sourceIP,
		AuthFailure:  opts.authFailure,
		DKIMDomain:   opts.dkimDomain,
		Search:       opts.search,
	}
	if opts.summary {
		printMailReportSummary(c.dir, opts.kind, ff)
		return
	}
	printMailReportsByKind(c.dir, opts.kind, ff)
}

func printMailReportSummary(dir *directory.SQLDirectory, kind string, ff directory.DMARCFailureFilter) {
	switch kind {
	case "dmarc":
		s, err := dir.DMARCSummary(ff.ReportFilter)
		if err != nil {
			log.Fatalf("hermex-admin: list-mail-reports dmarc summary: %v", err)
		}
		printDMARCSummaryTable(s)
	case "tlsrpt":
		s, err := dir.TLSSummary(ff.ReportFilter)
		if err != nil {
			log.Fatalf("hermex-admin: list-mail-reports tlsrpt summary: %v", err)
		}
		printTLSSummaryTable(s)
	case "failure":
		s, err := dir.DMARCFailureSummary(ff)
		if err != nil {
			log.Fatalf("hermex-admin: list-mail-reports failure summary: %v", err)
		}
		printDMARCFailureSummaryTable(s)
	default:
		log.Fatalf("hermex-admin: list-mail-reports: --summary supports dmarc, tlsrpt, or failure")
	}
}

func printDMARCFailureSummaryTable(rows []directory.DMARCFailureSummaryItem) {
	if len(rows) == 0 {
		outln("no DMARC failure summary data found")
		return
	}
	outf("%-20s %-18s %-15s %-20s %s\n", "DOMAIN", "SOURCE-IP", "FAILURE", "DKIM-DOMAIN", "COUNT")
	for i := range rows {
		r := rows[i]
		outf("%-20s %-18s %-15s %-20s %d\n", r.Domain, r.SourceIP, r.AuthFailure, r.DKIMDomain, r.Count)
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

func printMailReportsByKind(dir *directory.SQLDirectory, kind string, ff directory.DMARCFailureFilter) {
	switch kind {
	case "dmarc":
		reps, err := dir.ListDMARCReports(ff.ReportFilter)
		if err != nil {
			log.Fatalf("hermex-admin: list-mail-reports dmarc: %v", err)
		}
		printReportListings("DMARC", reps)
	case "tlsrpt":
		reps, err := dir.ListTLSReports(ff.ReportFilter)
		if err != nil {
			log.Fatalf("hermex-admin: list-mail-reports tlsrpt: %v", err)
		}
		printReportListings("TLS-RPT", reps)
	case "failure":
		fails, err := dir.ListDMARCFailuresFiltered(ff)
		if err != nil {
			log.Fatalf("hermex-admin: list-mail-reports failure: %v", err)
		}
		printDMARCFailures(fails)
	default:
		log.Fatalf("hermex-admin: list-mail-reports: unknown kind %q (must be dmarc, tlsrpt, or failure)", kind)
	}
}
