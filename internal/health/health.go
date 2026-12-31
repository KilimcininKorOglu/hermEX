// Package health serves a daemon's liveness and readiness over a small HTTP
// listener so the admin Live status monitor can report each daemon as up, down,
// or degraded. Every daemon mounts Handler on its own health address; the admin
// probes each daemon's /healthz and renders the result.
package health

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"hermex/internal/buildinfo"
	"hermex/internal/lifecycle"
	"hermex/internal/observability"
)

// Check is an optional readiness probe, typically a database ping, that reports
// whether a dependency the daemon needs is reachable. A nil error means healthy.
type Check struct {
	Name  string
	Probe func(ctx context.Context) error
}

// ReloadInfo summarizes a daemon's hot-reload and settings-epoch state on /healthz.
type ReloadInfo struct {
	Epoch              uint64   `json:"epoch"`
	LogLevel           string   `json:"log_level,omitempty"`
	ReadReplicaEnabled bool     `json:"read_replica_enabled,omitempty"`
	LastReloadAt       int64    `json:"last_reload_at,omitempty"`
	LastReason         string   `json:"last_reason,omitempty"`
	RestartRequired    []string `json:"restart_required,omitempty"`
	LastError          string   `json:"last_error,omitempty"`
	ReloadCount        uint64   `json:"reload_count,omitempty"`
}

// Status is the JSON a daemon reports at /healthz: its identity, how long it has
// been running, whether every readiness check passed, and per-check detail.
type Status struct {
	Service    string            `json:"service"`
	Version    string            `json:"version"`
	Uptime     int64             `json:"uptime_seconds"`
	OK         bool              `json:"ok"`
	DrainState string            `json:"drain_state,omitempty"`
	Reload     *ReloadInfo       `json:"reload,omitempty"`
	Checks     map[string]string `json:"checks,omitempty"`
}

// ReadinessStatus is the JSON a daemon reports at /readyz for load balancers.
type ReadinessStatus struct {
	Service    string            `json:"service"`
	Version    string            `json:"version"`
	Uptime     int64             `json:"uptime_seconds"`
	Ready      bool              `json:"ready"`
	DrainState string            `json:"drain_state"`
	Checks     map[string]string `json:"checks,omitempty"`
}

var (
	drainStateProvider atomic.Pointer[func() string]
	reloadInfoProvider atomic.Pointer[func() *ReloadInfo]
)

// SetReloadInfoProvider registers the callback supplying hot-reload state to /healthz.
func SetReloadInfoProvider(fn func() *ReloadInfo) {
	if fn == nil {
		reloadInfoProvider.Store(nil)
		return
	}
	reloadInfoProvider.Store(&fn)
}

// CurrentReloadInfo returns the latest hot-reload snapshot, or nil when unset.
func CurrentReloadInfo() *ReloadInfo {
	p := reloadInfoProvider.Load()
	if p == nil || *p == nil {
		return nil
	}
	return (*p)()
}

// SetDrainStateProvider registers the callback supplying this node's drain state
// ("active", "draining", or "maintenance") to /healthz and /readyz.
func SetDrainStateProvider(fn func() string) {
	if fn == nil {
		drainStateProvider.Store(nil)
		return
	}
	drainStateProvider.Store(&fn)
}

// CurrentDrainState returns the active drain state reported by the registered provider.
func CurrentDrainState() string {
	p := drainStateProvider.Load()
	if p == nil || *p == nil {
		return "active"
	}
	switch strings.ToLower(strings.TrimSpace((*p)())) {
	case "draining":
		return "draining"
	case "maintenance":
		return "maintenance"
	default:
		return "active"
	}
}

func runChecks(ctx context.Context, checks []Check) (bool, map[string]string) {
	if len(checks) == 0 {
		return true, nil
	}
	ok := true
	results := make(map[string]string, len(checks))
	for _, c := range checks {
		if err := c.Probe(ctx); err != nil {
			ok = false
			results[c.Name] = err.Error()
		} else {
			results[c.Name] = "ok"
		}
	}
	return ok, results
}

func writeJSONStatus(w http.ResponseWriter, service, endpoint string, code int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if code != http.StatusOK {
		w.WriteHeader(code)
	}
	if err := json.NewEncoder(w).Encode(body); err != nil {
		log.Printf("health: encode %s response for %s: %v", endpoint, service, err)
	}
}

// Handler serves GET /healthz (liveness) and GET /readyz (load-balancer readiness).
// /healthz stays 200 during draining/maintenance while reporting drain_state; /readyz
// answers 503 whenever any check fails or drain_state is not "active".
func Handler(service, version string, started time.Time, checks ...Check) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		ok, results := runChecks(r.Context(), checks)
		st := Status{
			Service:    service,
			Version:    version,
			Uptime:     int64(time.Since(started).Seconds()),
			OK:         ok,
			DrainState: CurrentDrainState(),
			Reload:     CurrentReloadInfo(),
			Checks:     results,
		}
		code := http.StatusOK
		if !st.OK {
			code = http.StatusServiceUnavailable
		}
		writeJSONStatus(w, service, "/healthz", code, &st)
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ok, results := runChecks(r.Context(), checks)
		ds := CurrentDrainState()
		ready := ok && ds == "active"
		st := ReadinessStatus{
			Service:    service,
			Version:    version,
			Uptime:     int64(time.Since(started).Seconds()),
			Ready:      ready,
			DrainState: ds,
			Checks:     results,
		}
		code := http.StatusOK
		if !ready {
			code = http.StatusServiceUnavailable
		}
		writeJSONStatus(w, service, "/readyz", code, &st)
	})
	mux.Handle("GET /metrics", observability.MetricsHandler())
	return mux
}

// component runs the health Handler on its own HTTP listener as a daemon
// lifecycle component; it satisfies lifecycle.Component.
type component struct {
	srv *http.Server
}

// Component wraps the health Handler in a daemon component listening on addr. A
// daemon adds it to the components it hands to lifecycle.Run; ListenAndServe
// returns http.ErrServerClosed after Shutdown, which the lifecycle runner treats
// as the normal stop path.
//
// The timeouts mirror the ones the shared HTTP base gives every other listener.
// This one carries no long-poll consumer, so unlike that base it can also bound
// the read and write phases outright: a health probe is a small request and a
// small JSON answer.
func Component(addr string, h http.Handler) *component {
	return &component{srv: &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 30 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}}
}

// Start runs the health listener until Shutdown is called.
func (c *component) Start() error { return c.srv.ListenAndServe() }

// Shutdown gracefully stops the health listener within ctx's deadline.
func (c *component) Shutdown(ctx context.Context) error { return c.srv.Shutdown(ctx) }

// Components is the daemon-main convenience: it returns the health component for
// service on addr when addr is non-empty, or nil when health is disabled, so a
// main can append it to its lifecycle components in one line. Uptime is measured
// from this call, which a main makes at startup. checks are the daemon's
// readiness probes (typically a directory database ping).
//
// The reported version is the binary's own release and source stamp
// (buildinfo.Display), read here rather than
// taken as a parameter so no daemon can be added without one. That is what the
// admin Live monitor's Version column shows, and the reason it exists: during a
// rolling restart the daemons share one database, and which of them are still on
// an older binary is the question schema compatibility turns on.
func Components(addr, service string, checks ...Check) []lifecycle.Component {
	if addr == "" {
		return nil
	}
	return []lifecycle.Component{Component(addr, Handler(service, buildinfo.Display(), time.Now(), checks...))}
}
