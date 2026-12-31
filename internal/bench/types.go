// Package bench runs bounded, safe-by-default protocol load profiles across
// SMTP, IMAP, JMAP, EAS, EWS, and Webmail while sampling MariaDB IOPS/locks
// and objectstore SQLite lock contention metrics.
package bench

import (
	"time"
)

// Supported protocol identifiers.
const (
	ProtoSMTP    = "smtp"
	ProtoIMAP    = "imap"
	ProtoJMAP    = "jmap"
	ProtoEAS     = "eas"
	ProtoEWS     = "ews"
	ProtoWebmail = "webmail"
)

// Profile names and hard limits.
const (
	ProfileSmoke  = "smoke"
	ProfileSmall  = "small"
	ProfileMedium = "medium"
	ProfileLarge  = "large"
	ProfileCustom = "custom"

	MaxWorkers       = 256
	MaxDuration      = 3600 * time.Second
	AdminMaxWorkers  = 16
	AdminMaxDuration = 60 * time.Second
	MaxRPS           = 10000
	maxSamplesPerPro = 100000
)

// Capacity verdict statuses.
const (
	VerdictOK        = "ok"
	VerdictWarn      = "warn"
	VerdictSaturated = "saturated"

	RunStatusCompleted = "completed"
	RunStatusWarn      = "warn"
	RunStatusFailed    = "failed"
)

// AllProtocols lists the six supported load test protocols in canonical order.
func AllProtocols() []string {
	return []string{ProtoSMTP, ProtoIMAP, ProtoJMAP, ProtoEAS, ProtoEWS, ProtoWebmail}
}

// Config configures one benchmark run. Password is never persisted or echoed in
// reports, error strings, or target summaries.
type Config struct {
	RunID          string        `json:"run_id,omitempty"`
	Profile        string        `json:"profile"`
	Protocols      []string      `json:"protocols"`
	Workers        int           `json:"workers"`
	Duration       time.Duration `json:"duration_ns"`
	RPS            int           `json:"rps,omitempty"`
	HTTPURL        string        `json:"http_url,omitempty"`
	SMTPAddr       string        `json:"smtp_addr,omitempty"`
	IMAPAddr       string        `json:"imap_addr,omitempty"`
	User           string        `json:"user,omitempty"`
	Password       string        `json:"-"`
	From           string        `json:"from,omitempty"`
	To             string        `json:"to,omitempty"`
	Insecure       bool          `json:"insecure,omitempty"`
	ConfirmTarget  bool          `json:"confirm_target,omitempty"`
	AllowWrite     bool          `json:"allow_write,omitempty"`
	AllowLocalIO   bool          `json:"allow_local_io,omitempty"`
	LocalSQLiteDir string        `json:"local_sqlite_dir,omitempty"`
	MetricsURLs    []string      `json:"metrics_urls,omitempty"`
	RequestTimeout time.Duration `json:"request_timeout_ns,omitempty"`
	AdminLimits    bool          `json:"-"`
}

// ProtocolStats summarizes latency, throughput, and errors for one protocol.
type ProtocolStats struct {
	Protocol     string  `json:"protocol"`
	Requests     int64   `json:"requests"`
	Errors       int64   `json:"errors"`
	ErrorRatePct float64 `json:"error_rate_pct"`
	RPS          float64 `json:"rps"`
	MinMS        float64 `json:"min_ms"`
	P50MS        float64 `json:"p50_ms"`
	P95MS        float64 `json:"p95_ms"`
	P99MS        float64 `json:"p99_ms"`
	MaxMS        float64 `json:"max_ms"`
	BytesRead    int64   `json:"bytes_read"`
	BytesWritten int64   `json:"bytes_written"`
	LastError    string  `json:"last_error,omitempty"`
}

// MariaDBMetrics captures INNODB IOPS, row throughput, QPS, and lock contention
// computed from before/after SHOW GLOBAL STATUS deltas and PROCESSLIST polling.
type MariaDBMetrics struct {
	Available         bool    `json:"available"`
	Note              string  `json:"note,omitempty"`
	ReadIOPS          float64 `json:"read_iops"`
	WriteIOPS         float64 `json:"write_iops"`
	FsyncIOPS         float64 `json:"fsync_iops"`
	RowsReadPS        float64 `json:"rows_read_ps"`
	RowsInsertedPS    float64 `json:"rows_inserted_ps"`
	RowsUpdatedPS     float64 `json:"rows_updated_ps"`
	RowsDeletedPS     float64 `json:"rows_deleted_ps"`
	QPS               float64 `json:"qps"`
	RowLockWaits      int64   `json:"row_lock_waits"`
	RowLockTimeMS     int64   `json:"row_lock_time_ms"`
	SlowQueries       int64   `json:"slow_queries"`
	MaxThreadsRunning int64   `json:"max_threads_running"`
	MaxWaitingLocks   int64   `json:"max_waiting_locks"`
}

// LocalSQLiteBench captures an isolated temporary mailbox WAL contention probe.
type LocalSQLiteBench struct {
	Executed         bool    `json:"executed"`
	Ops              int64   `json:"ops"`
	BusyErrors       int64   `json:"busy_errors"`
	FlockContentions int64   `json:"flock_contentions"`
	LockWaitMS       float64 `json:"lock_wait_ms"`
	P95MS            float64 `json:"p95_ms"`
	Error            string  `json:"error,omitempty"`
}

// SQLiteMetrics combines daemon-scraped /metrics contention deltas and the
// optional isolated local disk WAL micro-benchmark.
type SQLiteMetrics struct {
	TargetsSampled       int              `json:"targets_sampled"`
	DaemonBusyDelta      uint64           `json:"daemon_busy_delta"`
	DaemonContendDelta   uint64           `json:"daemon_contention_delta"`
	DaemonLockWaitMS     float64          `json:"daemon_lock_wait_ms"`
	DaemonFlockBusyDelta uint64           `json:"daemon_flock_busy_delta"`
	DaemonFlockContDelta uint64           `json:"daemon_flock_contention_delta"`
	LocalBench           LocalSQLiteBench `json:"local_bench"`
}

// CapacityVerdict summarizes bottlenecks and sizing recommendations.
type CapacityVerdict struct {
	Status          string   `json:"status"`
	EstimatedMaxRPS float64  `json:"estimated_max_rps"`
	Bottlenecks     []string `json:"bottlenecks"`
	Recommendations []string `json:"recommendations"`
}

// Report is the complete sanitized output of Run.
type Report struct {
	RunID         string          `json:"run_id"`
	Profile       string          `json:"profile"`
	TargetSummary string          `json:"target_summary"`
	Protocols     []string        `json:"protocols"`
	Workers       int             `json:"workers"`
	DurationMS    int64           `json:"duration_ms"`
	AllowWrite    bool            `json:"allow_write"`
	Status        string          `json:"status"`
	StartedAt     int64           `json:"started_at"`
	FinishedAt    int64           `json:"finished_at"`
	TotalRequests int64           `json:"total_requests"`
	TotalErrors   int64           `json:"total_errors"`
	TotalRPS      float64         `json:"total_rps"`
	Results       []ProtocolStats `json:"results"`
	MariaDB       MariaDBMetrics  `json:"mariadb"`
	SQLite        SQLiteMetrics   `json:"sqlite"`
	Verdict       CapacityVerdict `json:"verdict"`
}
