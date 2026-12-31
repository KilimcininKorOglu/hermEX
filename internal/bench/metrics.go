package bench

import (
	"bufio"
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type latencyRecorder struct {
	mu           sync.Mutex
	samples      []float64
	requests     int64
	errors       int64
	bytesRead    int64
	bytesWritten int64
	lastError    string
}

func (r *latencyRecorder) record(dur time.Duration, err error, readB, writeB int64) {
	ms := float64(dur.Nanoseconds()) / 1e6
	r.mu.Lock()
	r.requests++
	r.bytesRead += readB
	r.bytesWritten += writeB
	if err != nil {
		r.errors++
		if r.lastError == "" {
			r.lastError = clipErr(err.Error())
		}
	}
	if len(r.samples) < maxSamplesPerPro {
		r.samples = append(r.samples, ms)
	} else {
		idx := int(r.requests % maxSamplesPerPro)
		r.samples[idx] = ms
	}
	r.mu.Unlock()
}

func (r *latencyRecorder) finalize(proto string, elapsed time.Duration) ProtocolStats {
	r.mu.Lock()
	reqs := r.requests
	errs := r.errors
	rb := r.bytesRead
	wb := r.bytesWritten
	lastErr := r.lastError
	copied := append([]float64(nil), r.samples...)
	r.mu.Unlock()

	sort.Float64s(copied)
	sec := elapsed.Seconds()
	if sec <= 0 {
		sec = 1e-6
	}
	errRate := 0.0
	if reqs > 0 {
		errRate = 100.0 * float64(errs) / float64(reqs)
	}
	return ProtocolStats{
		Protocol:     proto,
		Requests:     reqs,
		Errors:       errs,
		ErrorRatePct: round2(errRate),
		RPS:          round2(float64(reqs) / sec),
		MinMS:        round2(percentile(copied, 0)),
		P50MS:        round2(percentile(copied, 50)),
		P95MS:        round2(percentile(copied, 95)),
		P99MS:        round2(percentile(copied, 99)),
		MaxMS:        round2(percentile(copied, 100)),
		BytesRead:    rb,
		BytesWritten: wb,
		LastError:    lastErr,
	}
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	if p <= 0 {
		return sorted[0]
	}
	if p >= 100 {
		return sorted[len(sorted)-1]
	}
	pos := (p / 100.0) * float64(len(sorted)-1)
	lo := int(math.Floor(pos))
	hi := int(math.Ceil(pos))
	if lo == hi {
		return sorted[lo]
	}
	frac := pos - float64(lo)
	return sorted[lo] + frac*(sorted[hi]-sorted[lo])
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func clipErr(msg string) string {
	s := strings.TrimSpace(msg)
	if len(s) > 180 {
		return s[:180]
	}
	return s
}

var statusKeySet = map[string]bool{
	"Innodb_data_reads":     true,
	"Innodb_data_writes":    true,
	"Innodb_data_fsyncs":    true,
	"Innodb_rows_read":      true,
	"Innodb_rows_inserted":  true,
	"Innodb_rows_updated":   true,
	"Innodb_rows_deleted":   true,
	"Innodb_row_lock_waits": true,
	"Innodb_row_lock_time":  true,
	"Questions":             true,
	"Slow_queries":          true,
	"Threads_running":       true,
}

func sampleMariaDBStatus(ctx context.Context, db *sql.DB) (out map[string]int64, err error) {
	if db == nil {
		return nil, errors.New("database handle unavailable")
	}
	qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rows, err := db.QueryContext(qctx, `SHOW GLOBAL STATUS`)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cErr := rows.Close(); cErr != nil && err == nil {
			err = cErr
		}
	}()
	return scanMariaDBStatusRows(rows)
}

func scanMariaDBStatusRows(rows *sql.Rows) (map[string]int64, error) {
	out := make(map[string]int64, len(statusKeySet))
	for rows.Next() {
		var name, raw string
		if sErr := rows.Scan(&name, &raw); sErr != nil {
			return nil, sErr
		}
		if !statusKeySet[name] {
			continue
		}
		v, pErr := strconv.ParseInt(raw, 10, 64)
		if pErr != nil {
			continue
		}
		out[name] = v
	}
	if rErr := rows.Err(); rErr != nil {
		return nil, rErr
	}
	return out, nil
}

func pollMariaDBProcesslist(ctx context.Context, db *sql.DB, maxThreads, maxWaiting *atomic.Int64) {
	if db == nil {
		return
	}
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	sampleOne := func() {
		qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		var waiting int64
		if err := db.QueryRowContext(
			qctx,
			`SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE STATE LIKE '%lock%' OR STATE LIKE 'Waiting for%'`,
		).Scan(&waiting); err == nil {
			storeMax(maxWaiting, waiting)
		}
		var name, raw string
		if err := db.QueryRowContext(qctx, `SHOW GLOBAL STATUS LIKE 'Threads_running'`).Scan(&name, &raw); err == nil {
			if n, pErr := strconv.ParseInt(raw, 10, 64); pErr == nil {
				storeMax(maxThreads, n)
			}
		}
	}
	sampleOne()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			sampleOne()
		}
	}
}

func storeMax(dst *atomic.Int64, val int64) {
	for {
		cur := dst.Load()
		if val <= cur || dst.CompareAndSwap(cur, val) {
			return
		}
	}
}

func diffMariaDB(before, after map[string]int64, elapsed time.Duration, maxThreads, maxWaiting int64) MariaDBMetrics {
	sec := elapsed.Seconds()
	if sec <= 0 {
		sec = 1e-6
	}
	delta := func(k string) int64 {
		d := after[k] - before[k]
		if d < 0 {
			return 0
		}
		return d
	}
	if maxThreads < after["Threads_running"] {
		maxThreads = after["Threads_running"]
	}
	return MariaDBMetrics{
		Available:         true,
		ReadIOPS:          round2(float64(delta("Innodb_data_reads")) / sec),
		WriteIOPS:         round2(float64(delta("Innodb_data_writes")) / sec),
		FsyncIOPS:         round2(float64(delta("Innodb_data_fsyncs")) / sec),
		RowsReadPS:        round2(float64(delta("Innodb_rows_read")) / sec),
		RowsInsertedPS:    round2(float64(delta("Innodb_rows_inserted")) / sec),
		RowsUpdatedPS:     round2(float64(delta("Innodb_rows_updated")) / sec),
		RowsDeletedPS:     round2(float64(delta("Innodb_rows_deleted")) / sec),
		QPS:               round2(float64(delta("Questions")) / sec),
		RowLockWaits:      delta("Innodb_row_lock_waits"),
		RowLockTimeMS:     delta("Innodb_row_lock_time"),
		SlowQueries:       delta("Slow_queries"),
		MaxThreadsRunning: maxThreads,
		MaxWaitingLocks:   maxWaiting,
	}
}

type scrapedSQLite struct {
	busy       uint64
	contention uint64
	waitSec    float64
	flockBusy  uint64
	flockCont  uint64
	targets    int
}

func scrapeSQLiteURLs(ctx context.Context, urls []string, insecure bool) scrapedSQLite {
	if len(urls) == 0 {
		return scrapedSQLite{}
	}
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: insecure, MinVersion: tls.VersionTLS12}, // #nosec G402 -- operator-controlled --insecure flag for local test certs
		},
	}
	var out scrapedSQLite
	for _, u := range urls {
		m, ok := fetchSQLiteCounters(ctx, client, u)
		if !ok {
			continue
		}
		out.targets++
		out.busy += m.busy
		out.contention += m.contention
		out.waitSec += m.waitSec
		out.flockBusy += m.flockBusy
		out.flockCont += m.flockCont
	}
	return out
}

func fetchSQLiteCounters(ctx context.Context, client *http.Client, targetURL string) (out scrapedSQLite, ok bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return scrapedSQLite{}, false
	}
	resp, err := client.Do(req)
	if err != nil {
		return scrapedSQLite{}, false
	}
	defer func() {
		if cerr := resp.Body.Close(); cerr != nil {
			out = scrapedSQLite{}
			ok = false
		}
	}()
	if resp.StatusCode != http.StatusOK {
		return scrapedSQLite{}, false
	}
	return parseSQLitePromText(io.LimitReader(resp.Body, 4<<20)), true
}

func parseSQLitePromText(r io.Reader) scrapedSQLite {
	var out scrapedSQLite
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		applyPromSample(&out, fields[0], fields[1])
	}
	return out
}

func applyPromSample(out *scrapedSQLite, name, rawVal string) {
	val, err := strconv.ParseFloat(rawVal, 64)
	if err != nil {
		return
	}
	switch name {
	case "hermex_sqlite_busy_total":
		out.busy += uint64(val)
	case "hermex_sqlite_contention_total":
		out.contention += uint64(val)
	case "hermex_sqlite_lock_wait_seconds_total":
		out.waitSec += val
	case "hermex_sqlite_flock_busy_total":
		out.flockBusy += uint64(val)
	case "hermex_sqlite_flock_contention_total":
		out.flockCont += uint64(val)
	}
}

func diffSQLiteScrapes(before, after scrapedSQLite) SQLiteMetrics {
	deltaU64 := func(a, b uint64) uint64 {
		if b < a {
			return 0
		}
		return b - a
	}
	waitMS := (after.waitSec - before.waitSec) * 1000
	if waitMS < 0 {
		waitMS = 0
	}
	return SQLiteMetrics{
		TargetsSampled:       after.targets,
		DaemonBusyDelta:      deltaU64(before.busy, after.busy),
		DaemonContendDelta:   deltaU64(before.contention, after.contention),
		DaemonLockWaitMS:     round2(waitMS),
		DaemonFlockBusyDelta: deltaU64(before.flockBusy, after.flockBusy),
		DaemonFlockContDelta: deltaU64(before.flockCont, after.flockCont),
	}
}

func runLocalSQLiteBench(ctx context.Context, baseDir string, workers int) (res LocalSQLiteBench) {
	if strings.TrimSpace(baseDir) == "" {
		return LocalSQLiteBench{}
	}
	tmpDir, err := os.MkdirTemp(baseDir, "hermex-bench-*")
	if err != nil {
		return LocalSQLiteBench{Executed: true, Error: err.Error()}
	}
	defer func() {
		if rErr := os.RemoveAll(tmpDir); rErr != nil && res.Error == "" {
			res.Error = rErr.Error()
		}
	}()
	return execLocalSQLiteProbe(ctx, filepath.Join(tmpDir, "mbox"), workers)
}

func execLocalSQLiteProbe(ctx context.Context, mboxDir string, workers int) (res LocalSQLiteBench) {
	st, err := objectstore.Open(mboxDir)
	if err != nil {
		return LocalSQLiteBench{Executed: true, Error: err.Error()}
	}
	defer func() {
		if cErr := st.Close(); cErr != nil && res.Error == "" {
			res.Error = cErr.Error()
		}
	}()
	if workers < 2 {
		workers = 2
	}
	if workers > 8 {
		workers = 8
	}
	before := objectstore.LockMetrics()
	rec := &latencyRecorder{}
	rawMsg := []byte("From: bench@example.invalid\r\nSubject: SQLite probe\r\n\r\nbody\r\n")
	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			runSQLiteProbeWorker(ctx, st, id, rawMsg, rec)
		}(w)
	}
	wg.Wait()
	after := objectstore.LockMetrics()
	stats := rec.finalize("sqlite", time.Second)
	waitMS := float64(after.SQLiteLockWaitNanos-before.SQLiteLockWaitNanos) / 1e6
	if waitMS < 0 {
		waitMS = 0
	}
	return LocalSQLiteBench{
		Executed:         true,
		Ops:              stats.Requests,
		BusyErrors:       int64(after.SQLiteBusyTotal - before.SQLiteBusyTotal),
		FlockContentions: int64(after.FlockContentionTotal - before.FlockContentionTotal),
		LockWaitMS:       round2(waitMS),
		P95MS:            stats.P95MS,
		Error:            stats.LastError,
	}
}

func runSQLiteProbeWorker(ctx context.Context, st *objectstore.Store, workerID int, rawMsg []byte, rec *latencyRecorder) {
	const opsPerWorker = 12
	for i := range opsPerWorker {
		if ctx.Err() != nil {
			return
		}
		start := time.Now()
		var opErr error
		if (i+workerID)%2 == 0 {
			_, opErr = st.AppendMessage(int64(mapi.PrivateFIDInbox), rawMsg, time.Now(), 0)
		} else {
			_, opErr = st.ListFolders()
		}
		rec.record(time.Since(start), opErr, int64(len(rawMsg)), int64(len(rawMsg)))
	}
}
