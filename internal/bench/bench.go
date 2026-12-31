package bench

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Deps provides optional live handles to Run for MariaDB telemetry and timestamps.
type Deps struct {
	DB  *sql.DB
	Now func() time.Time
}

// ResolveProfile fills missing Workers, Duration, and Protocols from the named
// preset profile while keeping explicit caller overrides.
func ResolveProfile(cfg Config) (Config, error) {
	name := strings.ToLower(strings.TrimSpace(cfg.Profile))
	if name == "" {
		name = ProfileSmoke
	}
	defW, defD, ok := profileDefaults(name)
	if !ok {
		return Config{}, fmt.Errorf("unknown profile %q (want smoke, small, medium, large, or custom)", cfg.Profile)
	}
	cfg.Profile = name
	if cfg.Workers == 0 {
		cfg.Workers = defW
	}
	if cfg.Duration == 0 {
		cfg.Duration = defD
	}
	if len(cfg.Protocols) == 0 {
		cfg.Protocols = AllProtocols()
	} else {
		cfg.Protocols = normalizeProtocols(cfg.Protocols)
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = 10 * time.Second
	}
	if strings.TrimSpace(cfg.RunID) == "" {
		cfg.RunID = newRunID()
	}
	return cfg, nil
}

func profileDefaults(name string) (int, time.Duration, bool) {
	switch name {
	case ProfileSmoke:
		return 2, 5 * time.Second, true
	case ProfileSmall:
		return 8, 30 * time.Second, true
	case ProfileMedium:
		return 24, 60 * time.Second, true
	case ProfileLarge:
		return 64, 120 * time.Second, true
	case ProfileCustom:
		return 4, 15 * time.Second, true
	default:
		return 0, 0, false
	}
}

func normalizeProtocols(raw []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for _, p := range raw {
		for _, part := range strings.Split(p, ",") {
			n := strings.ToLower(strings.TrimSpace(part))
			if n != "" && !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	return out
}

// ValidateConfig checks bounds, target safety gates, and required protocol fields.
func ValidateConfig(cfg Config) error {
	if err := validateBounds(cfg); err != nil {
		return err
	}
	if err := validateProtocols(cfg); err != nil {
		return err
	}
	if err := validateTargetSafety(cfg); err != nil {
		return err
	}
	if strings.TrimSpace(cfg.LocalSQLiteDir) != "" && !cfg.AllowLocalIO {
		return errors.New("local SQLite micro-benchmark requires AllowLocalIO (--allow-local-io)")
	}
	return nil
}

func validateBounds(cfg Config) error {
	maxW := MaxWorkers
	maxD := MaxDuration
	if cfg.AdminLimits {
		maxW = AdminMaxWorkers
		maxD = AdminMaxDuration
	}
	if cfg.Workers < 1 || cfg.Workers > maxW {
		return fmt.Errorf("workers must be between 1 and %d", maxW)
	}
	if cfg.Duration < time.Second || cfg.Duration > maxD {
		return fmt.Errorf("duration must be between 1s and %s", maxD)
	}
	if cfg.RPS < 0 || cfg.RPS > MaxRPS {
		return fmt.Errorf("rps must be between 0 and %d", MaxRPS)
	}
	return nil
}

func validateProtocols(cfg Config) error {
	if len(cfg.Protocols) == 0 {
		return errors.New("at least one protocol must be selected")
	}
	valid := AllProtocols()
	for _, p := range cfg.Protocols {
		if !slices.Contains(valid, p) {
			return fmt.Errorf("unsupported protocol %q", p)
		}
		if err := validateOneProtocol(cfg, p); err != nil {
			return err
		}
	}
	return nil
}

func validateOneProtocol(cfg Config, p string) error {
	if p == ProtoSMTP {
		if strings.TrimSpace(cfg.SMTPAddr) == "" {
			return errors.New("smtp requires smtp_addr")
		}
		if cfg.AllowWrite && (strings.TrimSpace(cfg.From) == "" || strings.TrimSpace(cfg.To) == "") {
			return errors.New("smtp write mode requires from and to addresses")
		}
		return nil
	}
	if p == ProtoIMAP {
		if strings.TrimSpace(cfg.IMAPAddr) == "" {
			return errors.New("imap requires imap_addr")
		}
		return requireCreds(cfg, p)
	}
	if strings.TrimSpace(cfg.HTTPURL) == "" {
		return fmt.Errorf("%s requires http_url", p)
	}
	return requireCreds(cfg, p)
}

func requireCreds(cfg Config, proto string) error {
	if strings.TrimSpace(cfg.User) == "" || cfg.Password == "" {
		return fmt.Errorf("%s requires user and password", proto)
	}
	return nil
}

func validateTargetSafety(cfg Config) error {
	if cfg.ConfirmTarget {
		return nil
	}
	targets := collectTargetHosts(cfg)
	for _, h := range targets {
		if !isLoopbackHost(h) {
			return fmt.Errorf("non-loopback target %q requires confirm_target (--confirm-target)", h)
		}
	}
	return nil
}

func collectTargetHosts(cfg Config) []string {
	var hosts []string
	hosts = appendURLHost(hosts, cfg.HTTPURL)
	hosts = appendAddrHost(hosts, cfg.SMTPAddr)
	hosts = appendAddrHost(hosts, cfg.IMAPAddr)
	for _, mu := range cfg.MetricsURLs {
		hosts = appendURLHost(hosts, mu)
	}
	return hosts
}

func appendURLHost(dst []string, raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return dst
	}
	if parsed, err := url.Parse(trimmed); err == nil && parsed.Hostname() != "" {
		return append(dst, parsed.Hostname())
	}
	return dst
}

func appendAddrHost(dst []string, raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return dst
	}
	addr, _ := normalizeMailAddr(trimmed, "0")
	if h, _, err := net.SplitHostPort(addr); err == nil && h != "" {
		return append(dst, h)
	}
	if addr != "" {
		return append(dst, addr)
	}
	return dst
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// SafeTargetSummary returns a password-free summary of benchmark targets.
func SafeTargetSummary(cfg Config) string {
	var parts []string
	if u := strings.TrimSpace(cfg.HTTPURL); u != "" {
		if parsed, err := url.Parse(u); err == nil {
			parts = append(parts, "http="+parsed.Scheme+"://"+parsed.Host)
		}
	}
	if s := strings.TrimSpace(cfg.SMTPAddr); s != "" {
		parts = append(parts, "smtp="+s)
	}
	if im := strings.TrimSpace(cfg.IMAPAddr); im != "" {
		parts = append(parts, "imap="+im)
	}
	return strings.Join(parts, " ")
}

// Run executes the configured workload across all selected protocols and returns
// a sanitized capacity report.
func Run(ctx context.Context, cfg Config, deps Deps) (Report, error) {
	resolved, err := ResolveProfile(cfg)
	if err != nil {
		return Report{}, err
	}
	if vErr := ValidateConfig(resolved); vErr != nil {
		return Report{}, vErr
	}
	nowFn := deps.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	started := nowFn()
	runCtx, cancel := context.WithTimeout(ctx, resolved.Duration)
	defer cancel()

	dbBefore, dbErr := sampleMariaDBStatus(ctx, deps.DB)
	sqBefore := scrapeSQLiteURLs(ctx, resolved.MetricsURLs, resolved.Insecure)

	var maxThreads, maxWaiting atomic.Int64
	pollCtx, pollCancel := context.WithCancel(runCtx)
	pollDone := make(chan struct{})
	go func() {
		defer close(pollDone)
		if dbErr == nil {
			pollMariaDBProcesslist(pollCtx, deps.DB, &maxThreads, &maxWaiting)
		}
	}()

	results := executeProtocols(runCtx, resolved)
	pollCancel()
	<-pollDone
	elapsed := time.Since(started)

	dbMetrics := finalizeMariaDB(ctx, deps.DB, dbBefore, dbErr, elapsed, maxThreads.Load(), maxWaiting.Load())
	sqMetrics := diffSQLiteScrapes(sqBefore, scrapeSQLiteURLs(ctx, resolved.MetricsURLs, resolved.Insecure))
	if resolved.AllowLocalIO && strings.TrimSpace(resolved.LocalSQLiteDir) != "" {
		sqMetrics.LocalBench = runLocalSQLiteBench(ctx, resolved.LocalSQLiteDir, resolved.Workers)
	}
	finished := nowFn()
	return buildReport(resolved, started, finished, elapsed, results, dbMetrics, sqMetrics), nil
}

func finalizeMariaDB(ctx context.Context, db *sql.DB, before map[string]int64, beforeErr error, elapsed time.Duration, maxThreads, maxWaiting int64) MariaDBMetrics {
	if db == nil {
		return MariaDBMetrics{Available: false, Note: "database handle not provided"}
	}
	if beforeErr != nil {
		return MariaDBMetrics{Available: false, Note: clipErr(beforeErr.Error())}
	}
	after, afterErr := sampleMariaDBStatus(ctx, db)
	if afterErr != nil {
		return MariaDBMetrics{Available: false, Note: clipErr(afterErr.Error())}
	}
	return diffMariaDB(before, after, elapsed, maxThreads, maxWaiting)
}

func executeProtocols(ctx context.Context, cfg Config) []ProtocolStats {
	recs := make([]*latencyRecorder, len(cfg.Protocols))
	for i := range cfg.Protocols {
		recs[i] = &latencyRecorder{}
	}
	start := time.Now()
	var wg sync.WaitGroup
	perProtoLimit := rateInterval(cfg.RPS, len(cfg.Protocols)*cfg.Workers)
	for i, proto := range cfg.Protocols {
		for w := range cfg.Workers {
			wg.Add(1)
			go func(idx int, p string, workerID int) {
				defer wg.Done()
				runProtocolWorker(ctx, p, cfg, workerID, perProtoLimit, recs[idx])
			}(i, proto, w)
		}
	}
	wg.Wait()
	elapsed := time.Since(start)
	out := make([]ProtocolStats, len(cfg.Protocols))
	for i, proto := range cfg.Protocols {
		out[i] = recs[i].finalize(proto, elapsed)
	}
	return out
}

func rateInterval(totalRPS, totalWorkers int) time.Duration {
	if totalRPS <= 0 || totalWorkers <= 0 {
		return 0
	}
	perWorker := float64(totalRPS) / float64(totalWorkers)
	if perWorker <= 0 {
		return 0
	}
	return time.Duration(float64(time.Second) / perWorker)
}

func runProtocolWorker(ctx context.Context, proto string, cfg Config, workerID int, interval time.Duration, rec *latencyRecorder) {
	wk := newProtoWorker(proto, cfg, workerID)
	if wk == nil {
		return
	}
	defer wk.close()
	for {
		if ctxExpired(ctx) {
			return
		}
		start := time.Now()
		res := wk.step(ctx)
		if ctxExpired(ctx) && isTimeoutOrCancel(res.err) {
			return
		}
		rec.record(time.Since(start), res.err, res.bytesRead, res.bytesWritten)
		if interval > 0 && !sleepCtx(ctx, interval-time.Since(start)) {
			return
		}
	}
}

func ctxExpired(ctx context.Context) bool {
	if ctx.Err() != nil {
		return true
	}
	if dl, ok := ctx.Deadline(); ok && !time.Now().Before(dl) {
		return true
	}
	return false
}

func isTimeoutOrCancel(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func buildReport(cfg Config, started, finished time.Time, elapsed time.Duration, results []ProtocolStats, db MariaDBMetrics, sq SQLiteMetrics) Report {
	var totalReq, totalErr int64
	for i := range results {
		totalReq += results[i].Requests
		totalErr += results[i].Errors
	}
	sec := elapsed.Seconds()
	if sec <= 0 {
		sec = 1e-6
	}
	totalRPS := round2(float64(totalReq) / sec)
	rep := Report{
		RunID:         cfg.RunID,
		Profile:       cfg.Profile,
		TargetSummary: SafeTargetSummary(cfg),
		Protocols:     append([]string(nil), cfg.Protocols...),
		Workers:       cfg.Workers,
		DurationMS:    elapsed.Milliseconds(),
		AllowWrite:    cfg.AllowWrite,
		StartedAt:     started.Unix(),
		FinishedAt:    finished.Unix(),
		TotalRequests: totalReq,
		TotalErrors:   totalErr,
		TotalRPS:      totalRPS,
		Results:       results,
		MariaDB:       db,
		SQLite:        sq,
	}
	rep.Verdict = EvaluateCapacity(rep)
	rep.Status = verdictToRunStatus(rep.Verdict.Status)
	return rep
}

func verdictToRunStatus(v string) string {
	switch v {
	case VerdictOK:
		return RunStatusCompleted
	case VerdictWarn:
		return RunStatusWarn
	default:
		return RunStatusFailed
	}
}

// EvaluateCapacity derives simple threshold-based bottlenecks and scaling advice.
func EvaluateCapacity(rep Report) CapacityVerdict {
	bottlenecks := []string{}
	recs := []string{}
	status := VerdictOK
	for _, r := range rep.Results {
		if r.ErrorRatePct >= 5.0 {
			status = escalate(status, VerdictSaturated)
			bottlenecks = append(bottlenecks, fmt.Sprintf("%s error rate %.2f%%", r.Protocol, r.ErrorRatePct))
			recs = append(recs, fmt.Sprintf("Inspect %s logs and connection/rate limits before scaling", r.Protocol))
		} else if r.ErrorRatePct > 0.5 || r.P95MS >= 500 {
			status = escalate(status, VerdictWarn)
			bottlenecks = append(bottlenecks, fmt.Sprintf("%s p95=%.2fms errors=%.2f%%", r.Protocol, r.P95MS, r.ErrorRatePct))
		}
	}
	status, bottlenecks, recs = evalStorageBottlenecks(rep, status, bottlenecks, recs)
	est := estimateMaxRPS(rep)
	if len(recs) == 0 {
		recs = append(recs, "Headroom looks healthy for the tested profile; re-run with medium or large profile before production cutover.")
	}
	return CapacityVerdict{
		Status:          status,
		EstimatedMaxRPS: est,
		Bottlenecks:     bottlenecks,
		Recommendations: recs,
	}
}

func evalStorageBottlenecks(rep Report, status string, bottlenecks, recs []string) (string, []string, []string) {
	if rep.SQLite.DaemonBusyDelta > 0 || rep.SQLite.LocalBench.BusyErrors > 0 {
		status = escalate(status, VerdictSaturated)
		bottlenecks = append(bottlenecks, "SQLite busy lock errors detected")
		recs = append(recs, "Add another backend pod or move hot mailboxes to faster NVMe storage")
	} else if rep.SQLite.DaemonContendDelta > 10 || rep.SQLite.LocalBench.FlockContentions > 5 {
		status = escalate(status, VerdictWarn)
		bottlenecks = append(bottlenecks, "Elevated SQLite lock contention")
		recs = append(recs, "Monitor mailbox write concurrency and split heavy accounts across pods")
	}
	if rep.MariaDB.Available && (rep.MariaDB.RowLockWaits > 5 || rep.MariaDB.MaxWaitingLocks > 5) {
		status = escalate(status, VerdictWarn)
		bottlenecks = append(bottlenecks, fmt.Sprintf("MariaDB lock waits=%d max_waiting=%d", rep.MariaDB.RowLockWaits, rep.MariaDB.MaxWaitingLocks))
		recs = append(recs, "Enable read_replica_dsn for reporting/audit reads and review InnoDB buffer pool sizing")
	}
	return status, bottlenecks, recs
}

func estimateMaxRPS(rep Report) float64 {
	if rep.TotalRPS <= 0 {
		return 0
	}
	if rep.Verdict.Status == VerdictSaturated {
		return rep.TotalRPS
	}
	maxP95 := 0.0
	for _, r := range rep.Results {
		if r.P95MS > maxP95 {
			maxP95 = r.P95MS
		}
	}
	if maxP95 <= 0 {
		return rep.TotalRPS
	}
	factor := 500.0 / maxP95
	if factor > 4.0 {
		factor = 4.0
	}
	if factor < 1.0 {
		factor = 1.0
	}
	return round2(rep.TotalRPS * factor)
}

func escalate(cur, next string) string {
	rank := func(s string) int {
		switch s {
		case VerdictSaturated:
			return 2
		case VerdictWarn:
			return 1
		default:
			return 0
		}
	}
	if rank(next) > rank(cur) {
		return next
	}
	return cur
}

// FormatText renders a compact operator-readable capacity report.
func FormatText(rep Report) string {
	var b strings.Builder
	writeFmt(&b, "hermex-bench run=%s profile=%s workers=%d duration=%dms write=%t\n",
		rep.RunID, rep.Profile, rep.Workers, rep.DurationMS, rep.AllowWrite)
	writeFmt(&b, "targets: %s\n", rep.TargetSummary)
	writeFmt(&b, "verdict: %s total_rps=%.2f estimated_max_rps=%.2f errors=%d/%d\n",
		rep.Verdict.Status, rep.TotalRPS, rep.Verdict.EstimatedMaxRPS, rep.TotalErrors, rep.TotalRequests)
	writeFmt(&b, "\n%-10s %8s %7s %8s %8s %8s %8s\n", "PROTOCOL", "REQS", "ERR%", "RPS", "P50(ms)", "P95(ms)", "P99(ms)")
	for _, r := range rep.Results {
		writeFmt(&b, "%-10s %8d %7.2f %8.2f %8.2f %8.2f %8.2f\n",
			r.Protocol, r.Requests, r.ErrorRatePct, r.RPS, r.P50MS, r.P95MS, r.P99MS)
	}
	if rep.MariaDB.Available {
		writeFmt(&b, "\nMariaDB: read_iops=%.2f write_iops=%.2f fsync_iops=%.2f qps=%.2f row_lock_waits=%d max_waiting=%d\n",
			rep.MariaDB.ReadIOPS, rep.MariaDB.WriteIOPS, rep.MariaDB.FsyncIOPS, rep.MariaDB.QPS,
			rep.MariaDB.RowLockWaits, rep.MariaDB.MaxWaitingLocks)
	} else {
		writeFmt(&b, "\nMariaDB: unavailable (%s)\n", rep.MariaDB.Note)
	}
	writeFmt(&b, "SQLite: targets=%d busy_delta=%d contention_delta=%d lock_wait_ms=%.2f flock_busy_delta=%d\n",
		rep.SQLite.TargetsSampled, rep.SQLite.DaemonBusyDelta, rep.SQLite.DaemonContendDelta,
		rep.SQLite.DaemonLockWaitMS, rep.SQLite.DaemonFlockBusyDelta)
	if rep.SQLite.LocalBench.Executed {
		writeFmt(&b, "SQLite local probe: ops=%d busy=%d flock_contentions=%d p95_ms=%.2f\n",
			rep.SQLite.LocalBench.Ops, rep.SQLite.LocalBench.BusyErrors,
			rep.SQLite.LocalBench.FlockContentions, rep.SQLite.LocalBench.P95MS)
	}
	for _, bn := range rep.Verdict.Bottlenecks {
		writeFmt(&b, "bottleneck: %s\n", bn)
	}
	for _, rc := range rep.Verdict.Recommendations {
		writeFmt(&b, "recommendation: %s\n", rc)
	}
	return b.String()
}

func writeFmt(b *strings.Builder, format string, args ...any) {
	if _, err := fmt.Fprintf(b, format, args...); err != nil {
		log.Printf("bench: format text: %v", err)
	}
}

// ExitCode returns 0 on healthy/warn (unless strict treats warn/saturated as nonzero).
func ExitCode(rep Report, strict bool) int {
	if rep.Verdict.Status == VerdictSaturated {
		return 1
	}
	if strict && rep.Verdict.Status != VerdictOK {
		return 1
	}
	return 0
}

func newRunID() string {
	var raw [6]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return fmt.Sprintf("bench-%d", time.Now().UnixNano())
	}
	return "bench-" + hex.EncodeToString(raw[:])
}
