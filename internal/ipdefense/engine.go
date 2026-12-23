// Package ipdefense enforces cross-daemon automatic IP/CIDR banning, allowlists,
// and progressive SMTP/Auth tarpitting backed by the shared directory store.
package ipdefense

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

const (
	defaultSnapshotTTL   = 5 * time.Second
	defaultQueueSize     = 2048
	defaultPruneInterval = 15 * time.Minute
	maxLocalKeys         = 50_000
)

// Store defines the directory operations used by the IP defense engine.
type Store interface {
	GetIPDefenseSettings() (directory.IPDefenseSettings, error)
	ListIPDefenseBans(includeExpired bool, nowUnix int64) ([]directory.IPDefenseBan, error)
	ListIPDefenseAllowlist() ([]directory.IPDefenseAllowEntry, error)
	RecordIPDefenseFailure(kind, protocol, remoteIP, targetUser string, nowUnix int64) (directory.IPDefenseFailureResult, error)
	RecordIPDefenseEvent(ev directory.IPDefenseEvent) error
	PruneIPDefenseData(nowUnix int64) (int64, int64, int64, error)
}

// Decision describes a single IP/CIDR evaluation result.
type Decision struct {
	Allowed         bool   `json:"allowed"`
	Blocked         bool   `json:"blocked"`
	Exempt          bool   `json:"exempt"`
	ExemptReason    string `json:"exempt_reason,omitempty"`
	MatchedTarget   string `json:"matched_target,omitempty"`
	Reason          string `json:"reason,omitempty"`
	EscalationLevel int    `json:"escalation_level,omitempty"`
	ExpiresAt       int64  `json:"expires_at,omitempty"`
	Permanent       bool   `json:"permanent,omitempty"`
	TarpitDelayMS   int64  `json:"tarpit_delay_ms,omitempty"`
}

// ObserverFunc receives defense telemetry notifications (fail, ban, block, tarpit, snapshot).
type ObserverFunc func(event, protocol, kind string, activeBans int64)

type asyncTask struct {
	isBlock    bool
	kind       string
	protocol   string
	remoteIP   string
	targetUser string
	reason     string
	nowUnix    int64
}

type localCounter struct {
	count       int
	windowStart time.Time
}

type compiledTarget struct {
	raw    string
	isPref bool
	pref   netip.Prefix
	addr   netip.Addr
}

type compiledBan struct {
	target compiledTarget
	ban    directory.IPDefenseBan
}

type snapshot struct {
	cfg       directory.IPDefenseSettings
	allow     []compiledTarget
	bans      []compiledBan
	loadedAt  time.Time
	hasLoaded bool
}

// Engine caches active bans/allowlists for lock-free hot-path checks and writes
// failure/block events asynchronously to avoid adding database latency to requests.
type Engine struct {
	store    Store
	service  string
	logger   *logging.Logger
	now      func() time.Time
	snap     atomic.Pointer[snapshot]
	queue    chan asyncTask
	stopCh   chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup

	mu         sync.Mutex
	localFails map[string]*localCounter
	inFlight   atomic.Int64
	dropped    atomic.Int64
}

var (
	globalEngine   atomic.Pointer[Engine]
	globalObserver atomic.Pointer[ObserverFunc]
)

// SetObserver registers an optional telemetry callback invoked on defense events.
func SetObserver(fn ObserverFunc) {
	if fn == nil {
		globalObserver.Store(nil)
		return
	}
	f := fn
	globalObserver.Store(&f)
}

func emitObserver(event, protocol, kind string, activeBans int64) {
	if p := globalObserver.Load(); p != nil && *p != nil {
		(*p)(event, protocol, kind, activeBans)
	}
}

// Install sets the process-wide Engine used by HTTP middleware, TCP gates, and authlimit.
func Install(e *Engine) {
	globalEngine.Store(e)
}

// Global returns the installed process-wide Engine, or nil when disabled.
func Global() *Engine {
	return globalEngine.Load()
}

// New constructs an Engine backed by store. Call Start to run background refresh/writers.
func New(service string, store Store, logger *logging.Logger) *Engine {
	e := &Engine{
		store:      store,
		service:    service,
		logger:     logger,
		now:        time.Now,
		queue:      make(chan asyncTask, defaultQueueSize),
		stopCh:     make(chan struct{}),
		localFails: make(map[string]*localCounter),
	}
	def := &snapshot{cfg: directory.DefaultIPDefenseSettings()}
	e.snap.Store(def)
	return e
}

// StartDaemon installs and starts the shared IP defense engine for service.
// It skips outbound-only helper daemons (fetchmail, notify) that accept no client logins.
func StartDaemon(ctx context.Context, service string, store Store, logger *logging.Logger) func() {
	if store == nil || service == "fetchmail" || service == "notify" {
		return func() {}
	}
	e := New(service, store, logger)
	e.Refresh()
	e.Start(ctx)
	Install(e)
	return func() {
		if Global() == e {
			Install(nil)
		}
		e.Stop()
	}
}

// Start launches the async event writer, snapshot refresher, and periodic pruner.
func (e *Engine) Start(ctx context.Context) {
	e.wg.Add(2)
	go e.runWriter(ctx)
	go e.runRefresher(ctx)
}

// Stop stops background goroutines and unblocks any pending tarpit waits.
func (e *Engine) Stop() {
	e.stopOnce.Do(func() {
		close(e.stopCh)
	})
	e.wg.Wait()
}

// Refresh reloads settings, allowlist, and active bans into the atomic snapshot.
// Errors fail open by preserving the previous snapshot so a transient DB outage never blocks traffic.
func (e *Engine) Refresh() {
	if e.store == nil {
		return
	}
	now := e.now()
	cfg, err := e.store.GetIPDefenseSettings()
	if err != nil {
		e.logWarn("ip_defense.settings_refresh_fail", err)
		return
	}
	allow, err := e.store.ListIPDefenseAllowlist()
	if err != nil {
		e.logWarn("ip_defense.allowlist_refresh_fail", err)
		return
	}
	bans, err := e.store.ListIPDefenseBans(false, now.UTC().Unix())
	if err != nil {
		e.logWarn("ip_defense.bans_refresh_fail", err)
		return
	}
	next := compileSnapshot(cfg, allow, bans, now)
	e.snap.Store(next)
	emitObserver("snapshot", e.service, "", int64(len(next.bans)))
}

func compileSnapshot(cfg directory.IPDefenseSettings, allow []directory.IPDefenseAllowEntry, bans []directory.IPDefenseBan, now time.Time) *snapshot {
	cAllow := make([]compiledTarget, 0, len(allow))
	for i := range allow {
		if ct, ok := compileTarget(allow[i].Target); ok {
			cAllow = append(cAllow, ct)
		}
	}
	cBans := make([]compiledBan, 0, len(bans))
	for i := range bans {
		if ct, ok := compileTarget(bans[i].Target); ok {
			cBans = append(cBans, compiledBan{target: ct, ban: bans[i]})
		}
	}
	return &snapshot{cfg: cfg, allow: cAllow, bans: cBans, loadedAt: now, hasLoaded: true}
}

func compileTarget(raw string) (compiledTarget, bool) {
	if p, err := netip.ParsePrefix(raw); err == nil {
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		return compiledTarget{raw: p.Masked().String(), isPref: true, pref: p.Masked()}, true
	}
	addr, ok := directory.ParseIPAddr(raw)
	if !ok {
		return compiledTarget{}, false
	}
	return compiledTarget{raw: addr.String(), addr: addr}, true
}

func (ct compiledTarget) matches(addr netip.Addr) bool {
	if ct.isPref {
		return ct.pref.Contains(addr)
	}
	return ct.addr == addr
}

// Evaluate checks remoteAddr against exemptions and active bans without performing DB I/O.
func (e *Engine) Evaluate(remoteAddr, kind string) Decision {
	addr, ok := directory.ParseIPAddr(remoteAddr)
	if !ok {
		return Decision{Allowed: true}
	}
	s := e.snap.Load()
	if s == nil || !s.cfg.Enabled {
		return Decision{Allowed: true}
	}
	if exempt, why := exemptFromSnapshot(addr, s); exempt {
		return Decision{Allowed: true, Exempt: true, ExemptReason: why}
	}
	nowUnix := e.now().UTC().Unix()
	for i := range s.bans {
		b := s.bans[i].ban
		if !b.Permanent && b.ExpiresAt > 0 && b.ExpiresAt <= nowUnix {
			continue
		}
		if s.bans[i].target.matches(addr) {
			return Decision{
				Allowed:         false,
				Blocked:         true,
				MatchedTarget:   b.Target,
				Reason:          b.Reason,
				EscalationLevel: b.EscalationLevel,
				ExpiresAt:       b.ExpiresAt,
				Permanent:       b.Permanent,
			}
		}
	}
	return Decision{
		Allowed:       true,
		TarpitDelayMS: e.tarpitDelayFor(addr, kind, s).Milliseconds(),
	}
}

func exemptFromSnapshot(addr netip.Addr, s *snapshot) (bool, string) {
	if s.cfg.ExemptLoopback && addr.IsLoopback() {
		return true, "loopback"
	}
	if s.cfg.ExemptPrivate && (addr.IsPrivate() || addr.IsLinkLocalUnicast()) {
		return true, "private"
	}
	for i := range s.allow {
		if s.allow[i].matches(addr) {
			return true, "allowlist"
		}
	}
	return false, ""
}

// CheckBlocked returns the blocking decision when global defense denies remoteAddr.
func CheckBlocked(protocol, remoteAddr string) (Decision, bool) {
	e := Global()
	if e == nil {
		return Decision{Allowed: true}, false
	}
	dec := e.Evaluate(remoteAddr, "")
	if !dec.Blocked {
		return dec, false
	}
	emitObserver("block", protocol, "", 0)
	e.enqueue(asyncTask{
		isBlock:  true,
		protocol: protocol,
		remoteIP: remoteAddr,
		reason:   dec.Reason,
		nowUnix:  e.now().UTC().Unix(),
	})
	return dec, true
}

// RecordFailure bumps the local counter immediately (for instant tarpit scaling) and
// enqueues the failure for persistent cross-daemon tracking and auto-banning.
func RecordFailure(kind, protocol, remoteAddr, targetUser string) {
	e := Global()
	if e == nil {
		return
	}
	e.RecordFailureAsync(kind, protocol, remoteAddr, targetUser)
}

// RecordFailureAsync records a failure on e without blocking the caller.
func (e *Engine) RecordFailureAsync(kind, protocol, remoteAddr, targetUser string) {
	addr, ok := directory.ParseIPAddr(remoteAddr)
	if !ok {
		return
	}
	s := e.snap.Load()
	if s == nil || !s.cfg.Enabled {
		return
	}
	if exempt, why := exemptFromSnapshot(addr, s); exempt && why != "" {
		return
	}
	e.bumpLocal(addr, kind, time.Duration(s.cfg.WindowSeconds)*time.Second)
	emitObserver("fail", protocol, kind, 0)
	e.enqueue(asyncTask{
		kind:       kind,
		protocol:   protocol,
		remoteIP:   addr.String(),
		targetUser: targetUser,
		nowUnix:    e.now().UTC().Unix(),
	})
}

func (e *Engine) bumpLocal(addr netip.Addr, kind string, window time.Duration) int {
	key := directory.ClientKeyForIP(addr.String()) + "|" + kind
	now := e.now()
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.localFails) >= maxLocalKeys {
		e.pruneLocalLocked(now, window)
	}
	c := e.localFails[key]
	if c == nil || now.Sub(c.windowStart) >= window {
		c = &localCounter{count: 1, windowStart: now}
		e.localFails[key] = c
		return 1
	}
	c.count++
	return c.count
}

func (e *Engine) localCount(addr netip.Addr, kind string, window time.Duration) int {
	key := directory.ClientKeyForIP(addr.String()) + "|" + kind
	now := e.now()
	e.mu.Lock()
	defer e.mu.Unlock()
	c := e.localFails[key]
	if c == nil || now.Sub(c.windowStart) >= window {
		return 0
	}
	return c.count
}

func (e *Engine) pruneLocalLocked(now time.Time, window time.Duration) {
	for k, c := range e.localFails {
		if now.Sub(c.windowStart) >= window {
			delete(e.localFails, k)
		}
	}
	if len(e.localFails) >= maxLocalKeys {
		clear(e.localFails)
	}
}

// Tarpit applies progressive delay on the global engine when enabled and slots permit.
func Tarpit(protocol, kind, remoteAddr string) {
	e := Global()
	if e == nil {
		return
	}
	e.WaitTarpit(context.Background(), protocol, kind, remoteAddr)
}

// TarpitDelay computes the progressive delay for remoteAddr and kind.
func (e *Engine) TarpitDelay(remoteAddr, kind string) time.Duration {
	addr, ok := directory.ParseIPAddr(remoteAddr)
	if !ok {
		return 0
	}
	s := e.snap.Load()
	if s == nil {
		return 0
	}
	return e.tarpitDelayFor(addr, kind, s)
}

func (e *Engine) tarpitDelayFor(addr netip.Addr, kind string, s *snapshot) time.Duration {
	if !s.cfg.Enabled || !s.cfg.TarpitEnabled || s.cfg.TarpitBaseMS <= 0 {
		return 0
	}
	if exempt, why := exemptFromSnapshot(addr, s); exempt && why != "" {
		return 0
	}
	hits := e.localCount(addr, kind, time.Duration(s.cfg.WindowSeconds)*time.Second)
	shift := min(max(hits-1, 0), 5)
	delayMS := min(int64(s.cfg.TarpitBaseMS)<<shift, int64(s.cfg.TarpitMaxMS))
	return time.Duration(delayMS) * time.Millisecond
}

// WaitTarpit sleeps for the progressive tarpit duration unless canceled or concurrency-capped.
func (e *Engine) WaitTarpit(ctx context.Context, protocol, kind, remoteAddr string) bool {
	delay := e.TarpitDelay(remoteAddr, kind)
	if delay <= 0 {
		return false
	}
	s := e.snap.Load()
	maxConc := int64(64)
	if s != nil && s.cfg.TarpitMaxConcurrent > 0 {
		maxConc = int64(s.cfg.TarpitMaxConcurrent)
	}
	if e.inFlight.Add(1) > maxConc {
		e.inFlight.Add(-1)
		return false
	}
	defer e.inFlight.Add(-1)
	emitObserver("tarpit", protocol, kind, 0)
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	case <-e.stopCh:
		return false
	}
}

func (e *Engine) enqueue(t asyncTask) {
	select {
	case e.queue <- t:
	default:
		n := e.dropped.Add(1)
		if n == 1 || n%100 == 0 {
			e.logWarn("ip_defense.queue_drop", fmt.Errorf("dropped=%d", n))
		}
	}
}

func (e *Engine) runWriter(ctx context.Context) {
	defer e.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case <-e.stopCh:
			return
		case t := <-e.queue:
			e.processTask(t)
		}
	}
}

func (e *Engine) processTask(t asyncTask) {
	if e.store == nil {
		return
	}
	if t.isBlock {
		if err := e.store.RecordIPDefenseEvent(directory.IPDefenseEvent{
			ClientKey:  directory.ClientKeyForIP(t.remoteIP),
			RemoteIP:   t.remoteIP,
			Protocol:   t.protocol,
			Action:     directory.IPDefenseActionBlock,
			Reason:     t.reason,
			OccurredAt: t.nowUnix,
		}); err != nil {
			e.logWarn("ip_defense.block_event_fail", err)
		}
		return
	}
	res, err := e.store.RecordIPDefenseFailure(t.kind, t.protocol, t.remoteIP, t.targetUser, t.nowUnix)
	if err != nil {
		e.logWarn("ip_defense.record_fail", err)
		return
	}
	if res.Banned {
		emitObserver("ban", t.protocol, t.kind, 0)
		e.Refresh()
	}
}

func (e *Engine) runRefresher(ctx context.Context) {
	defer e.wg.Done()
	refreshTick := time.NewTicker(defaultSnapshotTTL)
	pruneTick := time.NewTicker(defaultPruneInterval)
	defer refreshTick.Stop()
	defer pruneTick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-e.stopCh:
			return
		case <-refreshTick.C:
			e.Refresh()
		case <-pruneTick.C:
			e.prune()
		}
	}
}

func (e *Engine) prune() {
	if e.store == nil {
		return
	}
	s := e.snap.Load()
	win := 10 * time.Minute
	if s != nil && s.cfg.WindowSeconds > 0 {
		win = time.Duration(s.cfg.WindowSeconds) * time.Second
	}
	e.mu.Lock()
	e.pruneLocalLocked(e.now(), win)
	e.mu.Unlock()
	if e.service == "admin" {
		if _, _, _, err := e.store.PruneIPDefenseData(e.now().UTC().Unix()); err != nil {
			e.logWarn("ip_defense.prune_fail", err)
		}
	}
}

func (e *Engine) logWarn(name string, err error) {
	if e.logger == nil || err == nil {
		return
	}
	e.logger.Emit(logging.Event{
		Level:     logging.LevelWarn,
		Subsystem: logging.Subsystem(e.service),
		Name:      name,
		Err:       err.Error(),
	})
}
