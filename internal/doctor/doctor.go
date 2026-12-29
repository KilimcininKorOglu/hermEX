// Package doctor performs read-only operational diagnostics across config
// permissions, disk/inodes, MariaDB schema and locks, DNS/authentication
// records, TLS certificate expiry, ClamAV, NTP clock skew, local daemons, and
// inter-pod latency.
package doctor

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"strings"
	"time"

	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/podbridge"
)

// Check status values emitted in JSON and text reports.
const (
	StatusPass = "pass"
	StatusWarn = "warn"
	StatusFail = "fail"
	StatusSkip = "skip"
)

// Default settings applied when Options leaves fields unset.
const (
	DefaultTimeout   = 5 * time.Second
	DefaultNTPServer = "pool.ntp.org:123"
	MaxDNSDomains    = 10
)

// Directory lists metadata needed by read-only diagnostic checks.
type Directory interface {
	ListDomains() ([]directory.DomainInfo, error)
	ListTLSCerts() ([]directory.TLSCertInfo, error)
	ListHealthTargets() ([]directory.HealthTarget, error)
	ListServers() ([]directory.Server, error)
}

// DNSCheckFunc resolves domain DNS diagnostics using the caller's resolver and options.
type DNSCheckFunc func(ctx context.Context, domain string) ([]Check, error)

// Check captures one diagnostic outcome.
type Check struct {
	Name      string `json:"name"`
	Category  string `json:"category"`
	Status    string `json:"status"`
	Detail    string `json:"detail"`
	LatencyMS int64  `json:"latency_ms,omitempty"`
}

// Summary counts checks by status.
type Summary struct {
	Pass int `json:"pass"`
	Warn int `json:"warn"`
	Fail int `json:"fail"`
	Skip int `json:"skip"`
}

// Report is the full diagnostic snapshot returned by Run.
type Report struct {
	OK        bool    `json:"ok"`
	Timestamp string  `json:"timestamp"`
	NodeID    int     `json:"node_id"`
	Hostname  string  `json:"hostname"`
	Checks    []Check `json:"checks"`
	Summary   Summary `json:"summary"`
}

// Options tunes which checks run and their per-check timeout.
type Options struct {
	Domain    string        `json:"domain,omitempty"`
	SkipDNS   bool          `json:"skip_dns,omitempty"`
	SkipNTP   bool          `json:"skip_ntp,omitempty"`
	Timeout   time.Duration `json:"timeout,omitempty"`
	NTPServer string        `json:"ntp_server,omitempty"`
}

// Deps supplies live handles and optional test overrides to Run.
type Deps struct {
	ConfigPath            string
	Cfg                   *config.Config
	DB                    *sql.DB
	Dir                   Directory
	Bridge                *podbridge.Client
	ExpectedSchemaVersion int
	DNSCheck              DNSCheckFunc
	HTTPClient            *http.Client
	Now                   func() time.Time
}

// Run executes all diagnostic checks and returns a deterministic Report.
func Run(ctx context.Context, deps Deps, opts Options) Report {
	nowFn := deps.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultTimeout
	}
	if strings.TrimSpace(opts.NTPServer) == "" {
		opts.NTPServer = DefaultNTPServer
	}
	rep := Report{
		Timestamp: nowFn().UTC().Format(time.RFC3339),
		Checks:    make([]Check, 0, 24),
	}
	if deps.Cfg != nil {
		rep.NodeID = deps.Cfg.NodeIDValue()
		rep.Hostname = deps.Cfg.ServerHostname()
	}
	rep.Checks = append(rep.Checks, checkConfigFile(deps)...)
	rep.Checks = append(rep.Checks, checkDiskSpace(deps)...)
	rep.Checks = append(rep.Checks, checkMariaDB(ctx, deps, opts.Timeout)...)
	rep.Checks = append(rep.Checks, checkTLSCerts(deps, nowFn)...)
	rep.Checks = append(rep.Checks, checkClamAV(deps, opts.Timeout))
	rep.Checks = append(rep.Checks, checkNTP(ctx, opts, nowFn))
	rep.Checks = append(rep.Checks, checkDNS(ctx, deps, opts)...)
	rep.Checks = append(rep.Checks, checkDaemonsAndPods(ctx, deps, opts.Timeout)...)
	rep.Summary = summarizeChecks(rep.Checks)
	rep.OK = rep.Summary.Fail == 0
	return rep
}

func summarizeChecks(checks []Check) Summary {
	var sum Summary
	for i := range checks {
		switch checks[i].Status {
		case StatusPass:
			sum.Pass++
		case StatusWarn:
			sum.Warn++
		case StatusFail:
			sum.Fail++
		default:
			sum.Skip++
		}
	}
	return sum
}

// ExitCode maps a Report to a CLI exit code (0 on clean pass, 1 on fail or strict warn).
func ExitCode(rep Report, strict bool) int {
	if rep.Summary.Fail > 0 {
		return 1
	}
	if strict && rep.Summary.Warn > 0 {
		return 1
	}
	return 0
}

// FormatText renders a Report as a concise table for operators.
func FormatText(rep Report) string {
	var b strings.Builder
	writeLine(&b, fmt.Sprintf("hermEX doctor (node=%d host=%s at=%s)", rep.NodeID, rep.Hostname, rep.Timestamp))
	for i := range rep.Checks {
		c := rep.Checks[i]
		tag := strings.ToUpper(c.Status)
		if c.LatencyMS > 0 {
			writeLine(&b, fmt.Sprintf("[%-4s] %-10s %-30s %s (%dms)", tag, c.Category, c.Name, c.Detail, c.LatencyMS))
		} else {
			writeLine(&b, fmt.Sprintf("[%-4s] %-10s %-30s %s", tag, c.Category, c.Name, c.Detail))
		}
	}
	writeLine(&b, fmt.Sprintf("Summary: pass=%d warn=%d fail=%d skip=%d", rep.Summary.Pass, rep.Summary.Warn, rep.Summary.Fail, rep.Summary.Skip))
	return b.String()
}

func writeLine(b *strings.Builder, line string) {
	if n, err := b.WriteString(line + "\n"); err != nil || n != len(line)+1 {
		panic("doctor: strings.Builder write failed")
	}
}
