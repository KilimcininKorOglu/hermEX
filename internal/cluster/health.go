package cluster

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

// Circuit-breaker states for backend cluster pods.
const (
	HealthHealthy  = "healthy"
	HealthDegraded = "degraded"
	HealthOpen     = "open"
	HealthHalfOpen = "half_open"
)

const podNonceHeader = "X-Hermex-Pod-Nonce"

// HealthStore persists and queries cluster HA settings and node health in MariaDB.
type HealthStore interface {
	GetClusterHASettings() (directory.ClusterHASettings, error)
	UpsertClusterNodeHealth(h directory.ClusterNodeHealth) error
	ListClusterNodeHealth() ([]directory.ClusterNodeHealth, error)
}

// ProbeResult reports the outcome of one backend pod health check.
type ProbeResult struct {
	OK        bool
	Degraded  bool
	LatencyMS int
	Err       string
}

// ProbeFunc allows tests or callers to replace the default pod health probe.
type ProbeFunc func(ctx context.Context, srv directory.Server, secret []byte) ProbeResult

// FailoverFunc attempts automatic DAG failover when deadNodeID is unreachable.
type FailoverFunc func(ctx context.Context, storeKind, ref, maildir string, deadNodeID int) (newNodeID int, ok bool)

// NodeHealthSnapshot describes the live in-memory circuit-breaker state for one pod.
type NodeHealthSnapshot struct {
	NodeID              int    `json:"node_id"`
	State               string `json:"state"`
	ConsecutiveFailures int    `json:"consecutive_failures"`
	HalfOpenSuccesses   int    `json:"half_open_successes"`
	LastProbeAt         int64  `json:"last_probe_at"`
	LastOKAt            int64  `json:"last_ok_at"`
	LastLatencyMS       int    `json:"last_latency_ms"`
	OpenedUntil         int64  `json:"opened_until"`
	LastError           string `json:"last_error"`
}

// SetHealthProber configures active pod health probing and persistent HA storage.
func (r *Router) SetHealthProber(secret []byte, store HealthStore) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.secret = append([]byte(nil), secret...)
	r.healthStore = store
	if r.probeClient == nil {
		r.probeClient = newDefaultProbeHTTPClient()
	}
	if store != nil {
		if cfg, err := store.GetClusterHASettings(); err == nil {
			r.haSettings = cfg
		}
		if rows, err := store.ListClusterNodeHealth(); err == nil {
			r.loadHealthRowsLocked(rows)
		}
	}
	r.mu.Unlock()
}

// SetProbeFunc installs a custom health probe callback (primarily for unit tests).
func (r *Router) SetProbeFunc(fn ProbeFunc) {
	if r != nil {
		r.mu.Lock()
		r.probeFn = fn
		r.mu.Unlock()
	}
}

// SetFailoverHandler registers the DAG auto-failover callback invoked when an active pod trips open.
func (r *Router) SetFailoverHandler(fn FailoverFunc) {
	if r != nil {
		r.mu.Lock()
		r.failoverFn = fn
		r.mu.Unlock()
	}
}

func (r *Router) loadHealthRowsLocked(rows []directory.ClusterNodeHealth) {
	if r.health == nil {
		r.health = make(map[int]NodeHealthSnapshot)
	}
	for idx := range rows {
		row := rows[idx]
		r.health[row.NodeID] = NodeHealthSnapshot{
			NodeID:              row.NodeID,
			State:               normalizeHealthState(row.State),
			ConsecutiveFailures: row.ConsecutiveFailures,
			LastProbeAt:         row.LastProbeAt,
			LastOKAt:            row.LastOKAt,
			LastLatencyMS:       row.LastLatencyMS,
			OpenedUntil:         row.OpenedUntil,
			LastError:           row.LastError,
		}
	}
}

func normalizeHealthState(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case HealthDegraded:
		return HealthDegraded
	case HealthOpen:
		return HealthOpen
	case HealthHalfOpen:
		return HealthHalfOpen
	default:
		return HealthHealthy
	}
}

// HASettings returns the cached live-polled HA configuration.
func (r *Router) HASettings() directory.ClusterHASettings {
	if r == nil {
		return directory.DefaultClusterHASettings()
	}
	r.mu.RLock()
	cfg := r.haSettings
	r.mu.RUnlock()
	if cfg.ProbeIntervalSeconds <= 0 {
		return directory.DefaultClusterHASettings()
	}
	return cfg
}

// RefreshHASettings reloads cluster_ha_settings and persisted node health from MariaDB.
func (r *Router) RefreshHASettings() error {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	st := r.healthStore
	r.mu.RUnlock()
	if st == nil {
		return nil
	}
	cfg, err := st.GetClusterHASettings()
	if err != nil {
		return err
	}
	rows, rErr := st.ListClusterNodeHealth()
	r.mu.Lock()
	r.haSettings = cfg
	if rErr == nil {
		r.mergePersistedHealthLocked(rows)
	}
	r.mu.Unlock()
	return nil
}

func (r *Router) mergePersistedHealthLocked(rows []directory.ClusterNodeHealth) {
	if r.health == nil {
		r.health = make(map[int]NodeHealthSnapshot)
	}
	for idx := range rows {
		row := rows[idx]
		cur, ok := r.health[row.NodeID]
		if !ok || row.UpdatedAt > cur.LastProbeAt {
			r.health[row.NodeID] = NodeHealthSnapshot{
				NodeID:              row.NodeID,
				State:               normalizeHealthState(row.State),
				ConsecutiveFailures: row.ConsecutiveFailures,
				LastProbeAt:         row.LastProbeAt,
				LastOKAt:            row.LastOKAt,
				LastLatencyMS:       row.LastLatencyMS,
				OpenedUntil:         row.OpenedUntil,
				LastError:           row.LastError,
			}
		}
	}
}

// IsNodeRoutable reports whether nodeID is currently eligible to receive routed requests.
func (r *Router) IsNodeRoutable(nodeID int) bool {
	if r == nil || r.IsLocal(nodeID) {
		return true
	}
	if r.IsNodeMaintenance(nodeID) {
		return false
	}
	now := r.nowFn().Unix()
	r.mu.Lock()
	defer r.mu.Unlock()
	h, ok := r.health[nodeID]
	if !ok || h.State != HealthOpen {
		return true
	}
	if h.OpenedUntil > 0 && now >= h.OpenedUntil {
		h.State = HealthHalfOpen
		h.HalfOpenSuccesses = 0
		r.health[nodeID] = h
		return true
	}
	return false
}

// RecordNodeSuccess updates circuit-breaker state after a successful RPC or probe.
func (r *Router) RecordNodeSuccess(nodeID, latencyMS int, degraded bool) {
	if r == nil {
		return
	}
	now := r.nowFn().Unix()
	r.mu.Lock()
	cfg := r.haSettingsLocked()
	h := r.healthLocked(nodeID)
	next := computeSuccessSnapshot(h, cfg, now, latencyMS, degraded)
	r.health[nodeID] = next
	st := r.healthStore
	r.mu.Unlock()

	if st != nil {
		r.persistNodeHealth(st, next)
	}
}

func computeSuccessSnapshot(h NodeHealthSnapshot, cfg directory.ClusterHASettings, now int64, latencyMS int, degraded bool) NodeHealthSnapshot {
	h.LastProbeAt = now
	h.LastOKAt = now
	h.LastLatencyMS = latencyMS
	h.LastError = ""
	h.ConsecutiveFailures = 0
	if h.State == HealthHalfOpen {
		h.HalfOpenSuccesses++
		if h.HalfOpenSuccesses >= max(1, cfg.HalfOpenMaxProbes) {
			h.State = targetHealthyOrDegraded(degraded)
			h.HalfOpenSuccesses = 0
			h.OpenedUntil = 0
		}
		return h
	}
	h.State = targetHealthyOrDegraded(degraded)
	h.HalfOpenSuccesses = 0
	h.OpenedUntil = 0
	return h
}

func targetHealthyOrDegraded(degraded bool) string {
	if degraded {
		return HealthDegraded
	}
	return HealthHealthy
}

// RecordNodeFailure increments failure counters and opens the circuit when threshold is met.
func (r *Router) RecordNodeFailure(nodeID int, reason string) {
	if r == nil {
		return
	}
	now := r.nowFn().Unix()
	r.mu.Lock()
	cfg := r.haSettingsLocked()
	h := r.healthLocked(nodeID)
	prevState := h.State
	next := computeFailureSnapshot(h, cfg, now, reason)
	r.health[nodeID] = next
	st := r.healthStore
	r.mu.Unlock()

	if next.State == HealthOpen && prevState != HealthOpen && r.logger != nil {
		r.logger.Emit(logging.Event{
			Level: logging.LevelWarn, Subsystem: logging.System, Name: "cluster.circuit.opened",
			Fields: logging.Fields{"node_id": nodeID, "failures": next.ConsecutiveFailures}, Err: next.LastError,
		})
	}
	if st != nil {
		r.persistNodeHealth(st, next)
	}
}

func computeFailureSnapshot(h NodeHealthSnapshot, cfg directory.ClusterHASettings, now int64, reason string) NodeHealthSnapshot {
	h.LastProbeAt = now
	h.LastError = strings.TrimSpace(reason)
	h.ConsecutiveFailures++
	h.HalfOpenSuccesses = 0
	thresh := max(1, cfg.FailureThreshold)
	cooldown := int64(max(5, cfg.RecoveryCooldownSeconds))
	if h.State == HealthHalfOpen || h.ConsecutiveFailures >= thresh {
		h.State = HealthOpen
		h.OpenedUntil = now + cooldown
	} else {
		h.State = HealthDegraded
	}
	return h
}

// ResetCircuit manually closes and resets the circuit breaker for nodeID.
func (r *Router) ResetCircuit(nodeID int) {
	if r == nil {
		return
	}
	now := r.nowFn().Unix()
	next := NodeHealthSnapshot{
		NodeID:      nodeID,
		State:       HealthHealthy,
		LastProbeAt: now,
		LastOKAt:    now,
	}
	r.mu.Lock()
	if r.health == nil {
		r.health = make(map[int]NodeHealthSnapshot)
	}
	r.health[nodeID] = next
	st := r.healthStore
	r.mu.Unlock()
	if st != nil {
		r.persistNodeHealth(st, next)
	}
}

// NodeHealthSnapshots returns a node-ID-sorted snapshot of all tracked circuit states.
func (r *Router) NodeHealthSnapshots() []NodeHealthSnapshot {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	seen := make(map[int]NodeHealthSnapshot, len(r.health)+len(r.servers))
	for id := range r.health {
		seen[id] = r.health[id]
	}
	for id := range r.servers {
		if existing := seen[id]; existing.NodeID == 0 && existing.State == "" {
			seen[id] = NodeHealthSnapshot{NodeID: id, State: HealthHealthy}
		}
	}
	r.mu.RUnlock()
	out := make([]NodeHealthSnapshot, 0, len(seen))
	for _, v := range seen {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	return out
}

// ProbeAll actively checks all enabled remote servers and updates circuit state.
func (r *Router) ProbeAll(ctx context.Context) []NodeHealthSnapshot {
	if r == nil {
		return nil
	}
	servers := r.EnabledServers()
	var wg sync.WaitGroup
	for idx := range servers {
		srv := servers[idx]
		if !r.edgeOnly && srv.ID == r.localNodeID {
			r.RecordNodeSuccess(srv.ID, 0, false)
			continue
		}
		wg.Add(1)
		go func(target directory.Server) {
			defer wg.Done()
			r.ProbeNode(ctx, target)
		}(srv)
	}
	wg.Wait()
	return r.NodeHealthSnapshots()
}

// ProbeNode runs one active probe against target and records its success or failure.
func (r *Router) ProbeNode(ctx context.Context, target directory.Server) ProbeResult {
	cfg := r.HASettings()
	timeout := time.Duration(max(200, cfg.ProbeTimeoutMS)) * time.Millisecond
	pCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	r.mu.RLock()
	fn := r.probeFn
	sec := r.secret
	client := r.probeClient
	r.mu.RUnlock()

	var res ProbeResult
	if fn != nil {
		res = fn(pCtx, target, sec)
	} else {
		res = defaultProbePod(pCtx, client, target, sec)
	}
	if res.OK {
		r.RecordNodeSuccess(target.ID, res.LatencyMS, res.Degraded)
	} else {
		r.RecordNodeFailure(target.ID, res.Err)
	}
	return res
}

func (r *Router) persistNodeHealth(st HealthStore, h NodeHealthSnapshot) {
	if err := st.UpsertClusterNodeHealth(directory.ClusterNodeHealth{
		NodeID:              h.NodeID,
		State:               h.State,
		ConsecutiveFailures: h.ConsecutiveFailures,
		LastProbeAt:         h.LastProbeAt,
		LastOKAt:            h.LastOKAt,
		LastLatencyMS:       h.LastLatencyMS,
		OpenedUntil:         h.OpenedUntil,
		LastError:           h.LastError,
		ReportedBy:          r.localNodeID,
	}); err != nil && r.logger != nil {
		r.logger.Emit(logging.Event{
			Level: logging.LevelWarn, Subsystem: logging.System, Name: "cluster.health.persist_fail",
			Fields: logging.Fields{"node_id": h.NodeID}, Err: err.Error(),
		})
	}
}

func (r *Router) haSettingsLocked() directory.ClusterHASettings {
	if r.haSettings.ProbeIntervalSeconds <= 0 {
		return directory.DefaultClusterHASettings()
	}
	return r.haSettings
}

func (r *Router) healthLocked(nodeID int) NodeHealthSnapshot {
	if r.health == nil {
		r.health = make(map[int]NodeHealthSnapshot)
	}
	h, ok := r.health[nodeID]
	if !ok {
		return NodeHealthSnapshot{NodeID: nodeID, State: HealthHealthy}
	}
	return h
}

func newDefaultProbeHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // #nosec G402 -- internal pod-to-pod health probe authenticated via HMAC + nonce
		},
	}
}

func defaultProbePod(ctx context.Context, client *http.Client, srv directory.Server, secret []byte) ProbeResult {
	base := strings.TrimRight(strings.TrimSpace(srv.InternalHTTPURL), "/")
	if base != "" {
		return probePodHTTP(ctx, client, base, secret)
	}
	return probePodTCP(ctx, srv)
}

func probePodHTTP(ctx context.Context, client *http.Client, baseURL string, secret []byte) ProbeResult {
	if client == nil {
		client = newDefaultProbeHTTPClient()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/_internal/cluster/pod/admin/health", bytes.NewReader([]byte("{}")))
	if err != nil {
		return ProbeResult{Err: err.Error()}
	}
	req.Header.Set("Content-Type", "application/json")
	if err := StampOutboundHTTP(req, secret, 0, "", time.Now()); err != nil {
		return ProbeResult{Err: err.Error()}
	}
	nonce, err := randomProbeNonce()
	if err != nil {
		return ProbeResult{Err: err.Error()}
	}
	req.Header.Set(podNonceHeader, nonce)
	start := time.Now()
	resp, err := client.Do(req)
	lat := int(time.Since(start).Milliseconds())
	if err != nil {
		return ProbeResult{LatencyMS: lat, Err: err.Error()}
	}
	return parseProbeHTTPResponse(resp, lat)
}

func parseProbeHTTPResponse(resp *http.Response, latencyMS int) ProbeResult {
	body, rErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	cErr := resp.Body.Close()
	if err := errors.Join(rErr, cErr); err != nil {
		return ProbeResult{LatencyMS: latencyMS, Err: err.Error()}
	}
	if resp.StatusCode >= 500 {
		return ProbeResult{LatencyMS: latencyMS, Err: fmt.Sprintf("HTTP %d", resp.StatusCode)}
	}
	if resp.StatusCode != http.StatusOK {
		return ProbeResult{LatencyMS: latencyMS, Err: fmt.Sprintf("HTTP %d", resp.StatusCode)}
	}
	var payload struct {
		Results []struct {
			Name   string `json:"name"`
			Status string `json:"status"`
		} `json:"results"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return ProbeResult{LatencyMS: latencyMS, Err: err.Error()}
	}
	degraded := false
	for idx := range payload.Results {
		it := payload.Results[idx]
		if !strings.EqualFold(it.Status, "Up") {
			degraded = true
			break
		}
	}
	return ProbeResult{OK: true, Degraded: degraded, LatencyMS: latencyMS}
}

func probePodTCP(ctx context.Context, srv directory.Server) ProbeResult {
	addr := firstNonEmptyAddr(srv.InternalIMAPAddr, srv.InternalSMTPAddr, srv.InternalPOP3Addr, srv.InternalSieveAddr, srv.InternalLMTPAddr)
	if addr == "" {
		return ProbeResult{OK: true}
	}
	start := time.Now()
	var d net.Dialer
	nc, err := d.DialContext(ctx, "tcp", addr)
	lat := int(time.Since(start).Milliseconds())
	if err != nil {
		return ProbeResult{LatencyMS: lat, Err: err.Error()}
	}
	if cErr := nc.Close(); cErr != nil {
		return ProbeResult{OK: true, Degraded: true, LatencyMS: lat, Err: cErr.Error()}
	}
	return ProbeResult{OK: true, LatencyMS: lat}
}

func firstNonEmptyAddr(addrs ...string) string {
	for idx := range addrs {
		if t := strings.TrimSpace(addrs[idx]); t != "" {
			return t
		}
	}
	return ""
}

func randomProbeNonce() (string, error) {
	var b [16]byte
	n, err := rand.Read(b[:])
	if err != nil || n != len(b) {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
