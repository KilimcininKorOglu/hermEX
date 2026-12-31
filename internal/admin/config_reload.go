package admin

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/podbridge"
	"hermex/internal/reload"
)

type readReplicaStatusProvider interface {
	ReadReplicaStatus() directory.ReadReplicaStatus
}

type logReplicaStatsProvider interface {
	ReplicaStats() (enabled bool, queries, fallbacks uint64, lastErr string)
}

type configEpochPayload struct {
	Epoch       directory.SettingsEpoch     `json:"epoch"`
	Local       reload.Snapshot             `json:"local"`
	ReadReplica directory.ReadReplicaStatus `json:"read_replica"`
	Daemons     []daemonReloadRow           `json:"daemons"`
}

type daemonReloadRow struct {
	NodeID          int      `json:"node_id"`
	PodName         string   `json:"pod_name,omitempty"`
	Service         string   `json:"service"`
	Status          string   `json:"status"`
	Epoch           uint64   `json:"epoch"`
	LogLevel        string   `json:"log_level,omitempty"`
	ReplicaEnabled  bool     `json:"read_replica_enabled,omitempty"`
	LastReloadAt    int64    `json:"last_reload_at,omitempty"`
	LastReason      string   `json:"last_reason,omitempty"`
	RestartRequired []string `json:"restart_required"`
	LastError       string   `json:"last_error,omitempty"`
}

type reloadConfigReq struct {
	NodeID *int   `json:"node_id,omitempty"`
	NoBump bool   `json:"no_bump,omitempty"`
	Reason string `json:"reason,omitempty"`
}

type bumpEpochReq struct {
	Reason string `json:"reason,omitempty"`
}

type reloadNodeResult struct {
	NodeID             int      `json:"node_id"`
	OK                 bool     `json:"ok"`
	Epoch              uint64   `json:"epoch"`
	LogLevel           string   `json:"log_level,omitempty"`
	ReadReplicaEnabled bool     `json:"read_replica_enabled"`
	ChangedSafe        []string `json:"changed_safe"`
	RestartRequired    []string `json:"restart_required"`
	LastReloadAt       int64    `json:"last_reload_at,omitempty"`
	Error              string   `json:"error,omitempty"`
}

type reloadConfigResp struct {
	Epoch   directory.SettingsEpoch `json:"epoch"`
	Bumped  bool                    `json:"bumped"`
	Results []reloadNodeResult      `json:"results"`
}

// SetReloadCoordinator attaches the process hot-reload coordinator to the admin server.
func (s *Server) SetReloadCoordinator(r *reload.Coordinator) {
	s.reloader = r
}

func (s *Server) readReplicaSnapshot() directory.ReadReplicaStatus {
	var st directory.ReadReplicaStatus
	if p, ok := s.dir.(readReplicaStatusProvider); ok {
		st = p.ReadReplicaStatus()
	}
	if lp, ok := s.logs.(logReplicaStatsProvider); ok {
		en, q, fb, lerr := lp.ReplicaStats()
		st.LogEnabled = en
		st.LogQueries = q
		st.LogFallbacks = fb
		st.LogLastError = lerr
	}
	return st
}

func (s *Server) buildConfigEpochPayload(ctx context.Context) (configEpochPayload, error) {
	ep, err := s.dir.GetSettingsEpoch()
	if err != nil {
		return configEpochPayload{}, err
	}
	local := reload.Snapshot{Epoch: ep.Epoch, LogLevel: "info", ChangedSafe: []string{}, RestartRequired: []string{}}
	if s.reloader != nil {
		local = s.reloader.Snapshot()
		if local.ChangedSafe == nil {
			local.ChangedSafe = []string{}
		}
		if local.RestartRequired == nil {
			local.RestartRequired = []string{}
		}
	}
	daemons := s.collectDaemonReloadRows(ctx)
	return configEpochPayload{
		Epoch:       ep,
		Local:       local,
		ReadReplica: s.readReplicaSnapshot(),
		Daemons:     daemons,
	}, nil
}

func (s *Server) collectDaemonReloadRows(ctx context.Context) []daemonReloadRow {
	rows := []daemonReloadRow{}
	rep, err := s.probeClusterHealth(ctx)
	if err != nil {
		return rows
	}
	for i := range rep.Local {
		rows = append(rows, toDaemonReloadRow(s.nodeID, "", rep.Local[i]))
	}
	for i := range rep.Groups {
		g := rep.Groups[i]
		for j := range g.Results {
			rows = append(rows, toDaemonReloadRow(g.NodeID, g.PodName, g.Results[j]))
		}
	}
	return rows
}

func toDaemonReloadRow(nodeID int, podName string, hr healthResult) daemonReloadRow {
	row := daemonReloadRow{
		NodeID:          nodeID,
		PodName:         podName,
		Service:         hr.Name,
		Status:          hr.Status,
		RestartRequired: []string{},
	}
	if hr.Reload != nil {
		row.Epoch = hr.Reload.Epoch
		row.LogLevel = hr.Reload.LogLevel
		row.ReplicaEnabled = hr.Reload.ReadReplicaEnabled
		row.LastReloadAt = hr.Reload.LastReloadAt
		row.LastReason = hr.Reload.LastReason
		row.LastError = hr.Reload.LastError
		if len(hr.Reload.RestartRequired) > 0 {
			row.RestartRequired = append([]string(nil), hr.Reload.RestartRequired...)
		}
	}
	return row
}

func (s *Server) handleGetConfigEpoch(w http.ResponseWriter, r *http.Request) {
	payload, err := s.buildConfigEpochPayload(r.Context())
	if err != nil {
		s.fail(w, "could not read config epoch", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, payload)
}

func (s *Server) handleGetReadReplica(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, s.readReplicaSnapshot())
}

func (s *Server) handleBumpConfigEpoch(w http.ResponseWriter, r *http.Request) {
	var req bumpEpochReq
	if r.Body != nil {
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
	}
	actor := claimsOf(r).Login
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "admin-api"
	}
	ep, err := s.dir.BumpSettingsEpoch(reason, actor)
	if err != nil {
		s.fail(w, "could not bump settings epoch", err, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category:    "system",
		Action:      "config.epoch.bump",
		TargetType:  "config",
		Target:      "settings_epoch",
		DetailsJSON: encodeSanitizedDetails(map[string]any{"epoch": ep.Epoch, "reason": ep.Reason}),
	})
	writeJSON(w, ep)
}

func (s *Server) handleReloadConfig(w http.ResponseWriter, r *http.Request) {
	var req reloadConfigReq
	if r.Body != nil {
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
	}
	resp, err := s.executeConfigReload(r.Context(), req, claimsOf(r).Login)
	if err != nil {
		s.fail(w, "could not reload configuration", err, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category:    "system",
		Action:      "config.reload",
		TargetType:  "config",
		Target:      "config.json",
		DetailsJSON: encodeSanitizedDetails(map[string]any{"epoch": resp.Epoch.Epoch, "bumped": resp.Bumped, "nodes": len(resp.Results)}),
	})
	writeJSON(w, resp)
}

func (s *Server) executeConfigReload(ctx context.Context, req reloadConfigReq, actor string) (reloadConfigResp, error) {
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "admin-reload"
	}
	var ep directory.SettingsEpoch
	var err error
	bumped := false
	if !req.NoBump {
		ep, err = s.dir.BumpSettingsEpoch(reason, actor)
		if err != nil {
			return reloadConfigResp{}, err
		}
		bumped = true
	} else {
		ep, err = s.dir.GetSettingsEpoch()
		if err != nil {
			return reloadConfigResp{}, err
		}
	}
	targets := s.resolveReloadTargets(req.NodeID)
	results := make([]reloadNodeResult, 0, len(targets))
	for _, nodeID := range targets {
		results = append(results, s.reloadOneNode(ctx, nodeID, reason, ep.Epoch))
	}
	return reloadConfigResp{Epoch: ep, Bumped: bumped, Results: results}, nil
}

func (s *Server) resolveReloadTargets(only *int) []int {
	if only != nil {
		return []int{*only}
	}
	targets := []int{s.nodeID}
	if s.bridge == nil {
		return targets
	}
	servers, err := s.dir.ListServers()
	if err != nil {
		return targets
	}
	for i := range servers {
		srv := servers[i]
		if srv.Enabled && srv.ID != s.nodeID {
			targets = append(targets, srv.ID)
		}
	}
	return targets
}

func (s *Server) reloadOneNode(ctx context.Context, nodeID int, reason string, epoch uint64) reloadNodeResult {
	if nodeID == s.nodeID {
		return s.reloadLocalNode(reason, epoch)
	}
	if s.bridge == nil {
		return reloadNodeResult{
			NodeID: nodeID, OK: false, Epoch: epoch,
			ChangedSafe: []string{}, RestartRequired: []string{},
			Error: "podbridge unavailable",
		}
	}
	rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	resp, err := s.bridge.AdminReload(rctx, nodeID, reason)
	if err != nil {
		return reloadNodeResult{
			NodeID: nodeID, OK: false, Epoch: epoch,
			ChangedSafe: []string{}, RestartRequired: []string{},
			Error: err.Error(),
		}
	}
	return reloadResultFromPod(nodeID, resp)
}

func (s *Server) reloadLocalNode(reason string, fallbackEpoch uint64) reloadNodeResult {
	if s.reloader == nil {
		return reloadNodeResult{
			NodeID: s.nodeID, OK: true, Epoch: fallbackEpoch,
			ChangedSafe: []string{}, RestartRequired: []string{},
		}
	}
	snap := s.reloader.ReloadConfig(reason)
	changed := snap.ChangedSafe
	if changed == nil {
		changed = []string{}
	}
	restart := snap.RestartRequired
	if restart == nil {
		restart = []string{}
	}
	return reloadNodeResult{
		NodeID:             s.nodeID,
		OK:                 snap.LastError == "",
		Epoch:              snap.Epoch,
		LogLevel:           snap.LogLevel,
		ReadReplicaEnabled: snap.ReadReplicaEnabled,
		ChangedSafe:        changed,
		RestartRequired:    restart,
		LastReloadAt:       snap.LastReloadAt,
		Error:              snap.LastError,
	}
}

func reloadResultFromPod(nodeID int, resp podbridge.ReloadResp) reloadNodeResult {
	changed := resp.ChangedSafe
	if changed == nil {
		changed = []string{}
	}
	restart := resp.RestartRequired
	if restart == nil {
		restart = []string{}
	}
	return reloadNodeResult{
		NodeID:             nodeID,
		OK:                 resp.LastError == "",
		Epoch:              resp.Epoch,
		LogLevel:           resp.LogLevel,
		ReadReplicaEnabled: resp.ReadReplicaEnabled,
		ChangedSafe:        changed,
		RestartRequired:    restart,
		LastReloadAt:       resp.LastReloadAt,
		Error:              resp.LastError,
	}
}

func (s *Server) addReloadStatusData(r *http.Request, data map[string]any) {
	payload, err := s.buildConfigEpochPayload(r.Context())
	if err != nil {
		data["ReloadErr"] = s.notice("status.reloadReadFailed", err)
		return
	}
	data["Reload"] = payload
}

func (s *Server) handleUIReloadConfig(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	data := map[string]any{"CSRF": csrfCookieValue(r)}
	resp, err := s.executeConfigReload(r.Context(), reloadConfigReq{Reason: "admin-ui"}, cl.Login)
	if err != nil {
		data["ReloadErr"] = s.notice("status.reloadFailed", err)
		s.addReloadStatusData(r, data)
		s.render(w, r, "status-reload", data)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category:    "system",
		Action:      "config.reload",
		TargetType:  "config",
		Target:      "config.json",
		DetailsJSON: encodeSanitizedDetails(map[string]any{"epoch": resp.Epoch.Epoch, "bumped": resp.Bumped, "nodes": len(resp.Results)}),
	})
	data["ReloadOK"] = "status.reloadDone"
	data["ReloadResults"] = resp.Results
	s.addReloadStatusData(r, data)
	s.render(w, r, "status-reload", data)
}

func (s *Server) handleUIBumpConfigEpoch(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	data := map[string]any{"CSRF": csrfCookieValue(r)}
	ep, err := s.dir.BumpSettingsEpoch("admin-ui", cl.Login)
	if err != nil {
		data["ReloadErr"] = s.notice("status.reloadEpochFailed", err)
		s.addReloadStatusData(r, data)
		s.render(w, r, "status-reload", data)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category:    "system",
		Action:      "config.epoch.bump",
		TargetType:  "config",
		Target:      "settings_epoch",
		DetailsJSON: encodeSanitizedDetails(map[string]any{"epoch": ep.Epoch, "reason": ep.Reason}),
	})
	data["ReloadOK"] = "status.reloadEpochDone"
	s.addReloadStatusData(r, data)
	s.render(w, r, "status-reload", data)
}
