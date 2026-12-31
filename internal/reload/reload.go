// Package reload coordinates in-process SIGHUP configuration reloads and
// database-backed settings_epoch polling across all hermEX daemons.
package reload

import (
	"context"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/health"
	"hermex/internal/logging"
	"hermex/internal/tlscert"
)

// DefaultEpochPollInterval is how often daemons check the singleton settings_epoch row.
const DefaultEpochPollInterval = 5 * time.Second

// Options configures a daemon's hot-reload Coordinator.
type Options struct {
	Daemon           string
	ConfigPath       string
	Initial          *config.Config
	Logger           *logging.Logger
	EpochReader      func() (directory.SettingsEpoch, error)
	TLS              *tlscert.Provider
	ReadReplica      func(dsn string) error
	LogReaderReplica func(dsn string) error
	OnRefresh        []func()
	OnConfig         func(next *config.Config)
	PollInterval     time.Duration
}

// Snapshot captures the latest reload state and changed safe keys.
type Snapshot struct {
	Epoch              uint64   `json:"epoch"`
	LogLevel           string   `json:"log_level"`
	ReadReplicaEnabled bool     `json:"read_replica_enabled"`
	ConfigLoadedAt     int64    `json:"config_loaded_at"`
	LastReloadAt       int64    `json:"last_reload_at"`
	LastReason         string   `json:"last_reason"`
	ChangedSafe        []string `json:"changed_safe,omitempty"`
	RestartRequired    []string `json:"restart_required,omitempty"`
	LastError          string   `json:"last_error,omitempty"`
	ReloadCount        uint64   `json:"reload_count"`
}

// Coordinator applies safe config.json updates on SIGHUP and refreshes
// DB-backed runtime settings whenever settings_epoch advances.
type Coordinator struct {
	opts     Options
	interval time.Duration

	reloadMu     sync.Mutex
	mu           sync.RWMutex
	cur          *config.Config
	snap         Snapshot
	lastEpochErr string
}

// New constructs a Coordinator and applies the initial log_level immediately.
func New(opts Options) *Coordinator {
	interval := opts.PollInterval
	if interval <= 0 {
		interval = DefaultEpochPollInterval
	}
	now := time.Now().Unix()
	var initCopy *config.Config
	logLvl := "info"
	repEnabled := false
	if opts.Initial != nil {
		cp := *opts.Initial
		initCopy = &cp
		logLvl = config.NormalizeLogLevel(cp.LogLevel)
		repEnabled = strings.TrimSpace(cp.ReadReplicaDSN) != ""
	}
	if opts.Logger != nil {
		if lvl, ok := logging.ParseLevel(logLvl); ok {
			opts.Logger.SetLevel(lvl)
		}
	}
	var initEpoch uint64 = 1
	if opts.EpochReader != nil {
		if ep, err := opts.EpochReader(); err == nil && ep.Epoch > 0 {
			initEpoch = ep.Epoch
		}
	}
	return &Coordinator{
		opts:     opts,
		interval: interval,
		cur:      initCopy,
		snap: Snapshot{
			Epoch:              initEpoch,
			LogLevel:           logLvl,
			ReadReplicaEnabled: repEnabled,
			ConfigLoadedAt:     now,
			LastReason:         "startup",
		},
	}
}

// HealthInfo returns a cloned health.ReloadInfo snapshot for /healthz.
func (c *Coordinator) HealthInfo() *health.ReloadInfo {
	if c == nil {
		return nil
	}
	s := c.Snapshot()
	return &health.ReloadInfo{
		Epoch:              s.Epoch,
		LogLevel:           s.LogLevel,
		ReadReplicaEnabled: s.ReadReplicaEnabled,
		LastReloadAt:       s.LastReloadAt,
		LastReason:         s.LastReason,
		RestartRequired:    slices.Clone(s.RestartRequired),
		LastError:          s.LastError,
		ReloadCount:        s.ReloadCount,
	}
}

// Snapshot returns a copy of the latest reload state.
func (c *Coordinator) Snapshot() Snapshot {
	if c == nil {
		return Snapshot{}
	}
	c.mu.RLock()
	s := c.snap
	s.ChangedSafe = slices.Clone(s.ChangedSafe)
	s.RestartRequired = slices.Clone(s.RestartRequired)
	c.mu.RUnlock()
	return s
}

// ReloadConfig re-reads config.json, applies only safe reloadable fields,
// runs all DB-backed refresh hooks, and records any restart-required drift.
func (c *Coordinator) ReloadConfig(reason string) Snapshot {
	if c == nil {
		return Snapshot{}
	}
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()

	if strings.TrimSpace(reason) == "" {
		reason = "manual"
	}
	if strings.TrimSpace(c.opts.ConfigPath) == "" {
		c.runRefreshHooks()
		return c.recordRefreshOnly(reason)
	}
	c.mu.RLock()
	cur := c.cur
	c.mu.RUnlock()

	res, err := config.Reload(c.opts.ConfigPath, cur)
	if err != nil {
		return c.recordReloadFailure(reason, err)
	}
	errs := c.applySafeChanges(cur, res.Config, res.ChangedSafe)
	c.runRefreshHooks()
	return c.finishReload(reason, res, errs)
}

func (c *Coordinator) applySafeChanges(cur, next *config.Config, changed []string) []string {
	var errs []string
	if slices.Contains(changed, "log_level") && c.opts.Logger != nil {
		if lvl, ok := logging.ParseLevel(next.LogLevel); ok {
			c.opts.Logger.SetLevel(lvl)
		}
	}
	if err := c.applyTLSChange(cur, next, changed); err != nil {
		errs = append(errs, err.Error())
	}
	if err := c.applyReplicaChange(cur, next, changed); err != nil {
		errs = append(errs, err.Error())
	}
	if c.opts.OnConfig != nil {
		c.opts.OnConfig(next)
	}
	return errs
}

func (c *Coordinator) applyTLSChange(cur, next *config.Config, changed []string) error {
	if c.opts.TLS == nil {
		return nil
	}
	if !slices.Contains(changed, "tls_cert") && !slices.Contains(changed, "tls_key") {
		return nil
	}
	if err := c.opts.TLS.SetFileCertificate(next.TLSCert, next.TLSKey); err != nil {
		if cur != nil {
			next.TLSCert = cur.TLSCert
			next.TLSKey = cur.TLSKey
		}
		return err
	}
	return nil
}

func (c *Coordinator) applyReplicaChange(cur, next *config.Config, changed []string) error {
	if !slices.Contains(changed, "read_replica_dsn") {
		return nil
	}
	if c.opts.ReadReplica != nil {
		if err := c.opts.ReadReplica(next.ReadReplicaDSN); err != nil {
			if cur != nil {
				next.ReadReplicaDSN = cur.ReadReplicaDSN
			}
			return err
		}
	}
	if c.opts.LogReaderReplica != nil && strings.TrimSpace(next.LogDatabaseDSN) == "" {
		if err := c.opts.LogReaderReplica(next.ReadReplicaDSN); err != nil {
			return err
		}
	}
	return nil
}

func (c *Coordinator) recordReloadFailure(reason string, err error) Snapshot {
	now := time.Now().Unix()
	c.mu.Lock()
	c.snap.LastReloadAt = now
	c.snap.LastReason = reason
	c.snap.LastError = err.Error()
	snap := c.snap
	snap.ChangedSafe = slices.Clone(snap.ChangedSafe)
	snap.RestartRequired = slices.Clone(snap.RestartRequired)
	c.mu.Unlock()
	if c.opts.Logger != nil {
		c.opts.Logger.Emit(logging.Event{
			Level: logging.LevelWarn, Subsystem: logging.System, Name: "config.reload.fail",
			Fields: logging.Fields{"daemon": c.opts.Daemon, "reason": reason}, Err: err.Error(),
		})
	}
	return snap
}

func (c *Coordinator) recordRefreshOnly(reason string) Snapshot {
	epNum := c.readEpochQuiet()
	now := time.Now().Unix()
	c.mu.Lock()
	if epNum > 0 {
		c.snap.Epoch = epNum
	}
	c.snap.LastReloadAt = now
	c.snap.LastReason = reason
	c.snap.LastError = ""
	c.snap.ReloadCount++
	snap := c.snap
	snap.RestartRequired = slices.Clone(snap.RestartRequired)
	c.mu.Unlock()
	return snap
}

func (c *Coordinator) finishReload(reason string, res config.ReloadResult, errs []string) Snapshot {
	epNum := c.readEpochQuiet()
	now := time.Now().Unix()
	lastErr := strings.Join(errs, "; ")
	c.mu.Lock()
	c.cur = res.Config
	if epNum > 0 {
		c.snap.Epoch = epNum
	}
	c.snap.LogLevel = config.NormalizeLogLevel(res.Config.LogLevel)
	c.snap.ReadReplicaEnabled = strings.TrimSpace(res.Config.ReadReplicaDSN) != ""
	c.snap.LastReloadAt = now
	c.snap.LastReason = reason
	c.snap.ChangedSafe = slices.Clone(res.ChangedSafe)
	c.snap.RestartRequired = slices.Clone(res.RestartRequired)
	c.snap.LastError = lastErr
	c.snap.ReloadCount++
	snap := c.snap
	snap.ChangedSafe = slices.Clone(snap.ChangedSafe)
	snap.RestartRequired = slices.Clone(snap.RestartRequired)
	c.mu.Unlock()
	c.logReloadOutcome(reason, snap)
	return snap
}

func (c *Coordinator) logReloadOutcome(reason string, snap Snapshot) {
	if c.opts.Logger == nil {
		return
	}
	if len(snap.RestartRequired) > 0 {
		c.opts.Logger.Warn(logging.System, "config.reload.restart_required", logging.Fields{
			"daemon": c.opts.Daemon,
			"fields": strings.Join(snap.RestartRequired, ","),
		})
	}
	if snap.LastError != "" {
		c.opts.Logger.Emit(logging.Event{
			Level: logging.LevelWarn, Subsystem: logging.System, Name: "config.reload.partial",
			Fields: logging.Fields{"daemon": c.opts.Daemon, "reason": reason}, Err: snap.LastError,
		})
		return
	}
	c.opts.Logger.Info(logging.System, "config.reload.applied", logging.Fields{
		"daemon":    c.opts.Daemon,
		"reason":    reason,
		"log_level": snap.LogLevel,
		"epoch":     snap.Epoch,
		"changed":   strings.Join(snap.ChangedSafe, ","),
	})
}

// CheckEpoch reads settings_epoch once and triggers all DB refresh hooks if it moved.
func (c *Coordinator) CheckEpoch() bool {
	if c == nil || c.opts.EpochReader == nil {
		return false
	}
	ep, err := c.opts.EpochReader()
	if err != nil {
		c.noteEpochErr(err)
		return false
	}
	c.clearEpochErr()
	c.mu.RLock()
	curEpoch := c.snap.Epoch
	c.mu.RUnlock()
	if ep.Epoch == 0 || ep.Epoch == curEpoch {
		return false
	}
	c.runRefreshHooks()
	now := time.Now().Unix()
	reason := "epoch:" + strings.TrimSpace(ep.Reason)
	c.mu.Lock()
	c.snap.Epoch = ep.Epoch
	c.snap.LastReloadAt = now
	c.snap.LastReason = reason
	c.snap.ReloadCount++
	c.mu.Unlock()
	if c.opts.Logger != nil {
		c.opts.Logger.Info(logging.System, "config.epoch.applied", logging.Fields{
			"daemon": c.opts.Daemon,
			"epoch":  ep.Epoch,
			"reason": ep.Reason,
		})
	}
	return true
}

func (c *Coordinator) readEpochQuiet() uint64 {
	if c.opts.EpochReader == nil {
		return 0
	}
	ep, err := c.opts.EpochReader()
	if err != nil {
		return 0
	}
	return ep.Epoch
}

func (c *Coordinator) noteEpochErr(err error) {
	msg := err.Error()
	c.mu.Lock()
	prev := c.lastEpochErr
	c.lastEpochErr = msg
	c.mu.Unlock()
	if prev != msg && c.opts.Logger != nil {
		c.opts.Logger.Emit(logging.Event{
			Level: logging.LevelWarn, Subsystem: logging.System, Name: "settings_epoch.read.fail",
			Fields: logging.Fields{"daemon": c.opts.Daemon}, Err: msg,
		})
	}
}

func (c *Coordinator) clearEpochErr() {
	c.mu.Lock()
	c.lastEpochErr = ""
	c.mu.Unlock()
}

func (c *Coordinator) runRefreshHooks() {
	for _, fn := range c.opts.OnRefresh {
		if fn != nil {
			fn()
		}
	}
}

// Run blocks until ctx is cancelled, handling SIGHUP reloads and periodic
// settings_epoch checks.
func (c *Coordinator) Run(ctx context.Context) {
	if c == nil {
		return
	}
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGHUP)
	defer signal.Stop(sigCh)
	tick := time.NewTicker(c.interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-sigCh:
			c.ReloadConfig("sighup")
		case <-tick.C:
			c.CheckEpoch()
		}
	}
}
