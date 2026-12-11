package admin

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/cluster"
	"hermex/internal/directory"
	"hermex/internal/logging"
)

type clusterHASettingsReq struct {
	ProbeIntervalSeconds     *int  `json:"probe_interval_seconds"`
	ProbeTimeoutMS           *int  `json:"probe_timeout_ms"`
	FailureThreshold         *int  `json:"failure_threshold"`
	RecoveryCooldownSeconds  *int  `json:"recovery_cooldown_seconds"`
	HalfOpenMaxProbes        *int  `json:"half_open_max_probes"`
	AutoFailoverEnabled      *bool `json:"auto_failover_enabled"`
	MaxFailoverLagSeconds    *int  `json:"max_failover_lag_seconds"`
	AutoRebalanceEnabled     *bool `json:"auto_rebalance_enabled"`
	RebalanceThresholdPct    *int  `json:"rebalance_threshold_pct"`
	RebalanceCooldownSeconds *int  `json:"rebalance_cooldown_seconds"`
	RebalanceMaxConcurrent   *int  `json:"rebalance_max_concurrent"`
}

type clusterNodeHealthView struct {
	NodeID              int    `json:"node_id"`
	Name                string `json:"name"`
	Enabled             bool   `json:"enabled"`
	Weight              int    `json:"weight"`
	State               string `json:"state"`
	ConsecutiveFailures int    `json:"consecutive_failures"`
	LastProbeAt         int64  `json:"last_probe_at"`
	LastOKAt            int64  `json:"last_ok_at"`
	LastLatencyMS       int    `json:"last_latency_ms"`
	OpenedUntil         int64  `json:"opened_until"`
	LastError           string `json:"last_error"`
	ReportedBy          int    `json:"reported_by"`
}

type clusterRebalancePlanResp struct {
	Plan                 cluster.RebalancePlan `json:"plan"`
	PendingUndoSends     int                   `json:"pending_undo_sends"`
	AutoRebalanceEnabled bool                  `json:"auto_rebalance_enabled"`
	LastRebalanceAt      int64                 `json:"last_rebalance_at"`
}

type clusterRebalanceExecReq struct {
	MaxMoves int `json:"max_moves"`
}

type clusterRebalanceExecResp struct {
	QueuedJobs []directory.MigrationJob `json:"queued_jobs"`
	Skipped    []string                 `json:"skipped,omitempty"`
	Plan       cluster.RebalancePlan    `json:"plan"`
}

func (s *Server) handleGetClusterHASettings(w http.ResponseWriter, r *http.Request) {
	if r == nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	cfg, err := s.dir.GetClusterHASettings()
	if err != nil {
		s.fail(w, "could not load cluster ha settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, cfg)
}

func (s *Server) handleSetClusterHASettings(w http.ResponseWriter, r *http.Request) {
	var req clusterHASettingsReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	cur, err := s.dir.GetClusterHASettings()
	if err != nil {
		s.fail(w, "could not load cluster ha settings", err, http.StatusInternalServerError)
		return
	}
	mergeClusterHAReq(&cur, req)
	if err := s.dir.SetClusterHASettings(cur); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if s.clusterRouter != nil {
		if rErr := s.clusterRouter.RefreshHASettings(); rErr != nil && s.logger != nil {
			s.logger.Warn(logging.Admin, "cluster.ha.refresh", logging.Fields{"err": rErr.Error()})
		}
	}
	s.auditClusterHA(r, "cluster.ha_settings.update", "singleton", cur)
	saved, gErr := s.dir.GetClusterHASettings()
	if gErr != nil {
		writeJSON(w, cur)
		return
	}
	writeJSON(w, saved)
}

func mergeClusterHAReq(dst *directory.ClusterHASettings, req clusterHASettingsReq) {
	setIf(&dst.ProbeIntervalSeconds, req.ProbeIntervalSeconds)
	setIf(&dst.ProbeTimeoutMS, req.ProbeTimeoutMS)
	setIf(&dst.FailureThreshold, req.FailureThreshold)
	setIf(&dst.RecoveryCooldownSeconds, req.RecoveryCooldownSeconds)
	setIf(&dst.HalfOpenMaxProbes, req.HalfOpenMaxProbes)
	setIf(&dst.AutoFailoverEnabled, req.AutoFailoverEnabled)
	setIf(&dst.MaxFailoverLagSeconds, req.MaxFailoverLagSeconds)
	setIf(&dst.AutoRebalanceEnabled, req.AutoRebalanceEnabled)
	setIf(&dst.RebalanceThresholdPct, req.RebalanceThresholdPct)
	setIf(&dst.RebalanceCooldownSeconds, req.RebalanceCooldownSeconds)
	setIf(&dst.RebalanceMaxConcurrent, req.RebalanceMaxConcurrent)
}

func (s *Server) handleListClusterHealth(w http.ResponseWriter, r *http.Request) {
	if r == nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	views, pending, err := s.buildClusterHealthViews()
	if err != nil {
		s.fail(w, "could not load cluster health", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{
		"nodes":              views,
		"pending_undo_sends": pending,
	})
}

func (s *Server) buildClusterHealthViews() ([]clusterNodeHealthView, int, error) {
	servers, err := s.dir.ListServers()
	if err != nil {
		return nil, 0, err
	}
	healthMap, err := s.mergedHealthSnapshotMap()
	if err != nil {
		return nil, 0, err
	}
	dbRows, err := s.dir.ListClusterNodeHealth()
	if err != nil {
		return nil, 0, err
	}
	reportedMap := make(map[int]int, len(dbRows))
	for i := range dbRows {
		reportedMap[dbRows[i].NodeID] = dbRows[i].ReportedBy
	}
	pending, pErr := s.dir.CountPendingUndoSends()
	if pErr != nil {
		return nil, 0, pErr
	}
	views := make([]clusterNodeHealthView, 0, len(servers))
	for i := range servers {
		views = append(views, makeNodeHealthView(servers[i], healthMap[servers[i].ID], reportedMap[servers[i].ID]))
	}
	return views, pending, nil
}

func makeNodeHealthView(srv directory.Server, snap cluster.NodeHealthSnapshot, reportedBy int) clusterNodeHealthView {
	state := snap.State
	if state == "" {
		state = cluster.HealthHealthy
	}
	return clusterNodeHealthView{
		NodeID:              srv.ID,
		Name:                srv.Name,
		Enabled:             srv.Enabled,
		Weight:              srv.Weight,
		State:               state,
		ConsecutiveFailures: snap.ConsecutiveFailures,
		LastProbeAt:         snap.LastProbeAt,
		LastOKAt:            snap.LastOKAt,
		LastLatencyMS:       snap.LastLatencyMS,
		OpenedUntil:         snap.OpenedUntil,
		LastError:           snap.LastError,
		ReportedBy:          reportedBy,
	}
}

func (s *Server) mergedHealthSnapshotMap() (map[int]cluster.NodeHealthSnapshot, error) {
	rows, err := s.dir.ListClusterNodeHealth()
	if err != nil {
		return nil, err
	}
	out := make(map[int]cluster.NodeHealthSnapshot, len(rows))
	for i := range rows {
		r := rows[i]
		out[r.NodeID] = cluster.NodeHealthSnapshot{
			NodeID:              r.NodeID,
			State:               r.State,
			ConsecutiveFailures: r.ConsecutiveFailures,
			LastProbeAt:         r.LastProbeAt,
			LastOKAt:            r.LastOKAt,
			LastLatencyMS:       r.LastLatencyMS,
			OpenedUntil:         r.OpenedUntil,
			LastError:           r.LastError,
		}
	}
	if s.clusterRouter != nil {
		snaps := s.clusterRouter.NodeHealthSnapshots()
		for i := range snaps {
			snap := snaps[i]
			out[snap.NodeID] = snap
		}
	}
	return out, nil
}

func (s *Server) handleProbeClusterHealth(w http.ResponseWriter, r *http.Request) {
	if s.clusterRouter == nil {
		http.Error(w, "cluster router unavailable", http.StatusServiceUnavailable)
		return
	}
	snaps := s.clusterRouter.ProbeAll(r.Context())
	views, pending, err := s.buildClusterHealthViews()
	if err != nil {
		s.fail(w, "could not load probed cluster health", err, http.StatusInternalServerError)
		return
	}
	s.auditClusterHA(r, "cluster.health.probe", "all", map[string]int{"nodes": len(snaps)})
	writeJSON(w, map[string]any{
		"nodes":              views,
		"pending_undo_sends": pending,
	})
}

func (s *Server) handleResetNodeCircuit(w http.ResponseWriter, r *http.Request) {
	id, ok := parseNodeIDParam(w, r, "id")
	if !ok {
		return
	}
	srv, found, err := s.dir.GetServer(id)
	if err != nil {
		s.fail(w, "could not load server", err, http.StatusInternalServerError)
		return
	}
	if !found || srv.ID != id {
		http.Error(w, "no such server", http.StatusNotFound)
		return
	}
	if err := s.resetNodeCircuitState(id); err != nil {
		s.fail(w, "could not reset circuit breaker", err, http.StatusInternalServerError)
		return
	}
	s.auditClusterHA(r, "cluster.circuit.reset", strconv.Itoa(id), map[string]int{"node_id": id})
	writeJSON(w, map[string]any{"node_id": id, "state": cluster.HealthHealthy})
}

func (s *Server) resetNodeCircuitState(id int) error {
	if s.clusterRouter != nil {
		s.clusterRouter.ResetCircuit(id)
	}
	now := time.Now().Unix()
	return s.dir.UpsertClusterNodeHealth(directory.ClusterNodeHealth{
		NodeID:     id,
		State:      cluster.HealthHealthy,
		LastOKAt:   now,
		ReportedBy: s.nodeID,
	})
}

func (s *Server) handlePlanClusterRebalance(w http.ResponseWriter, r *http.Request) {
	if r == nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	resp, err := s.computeCurrentRebalanceResp()
	if err != nil {
		s.fail(w, "could not compute rebalance plan", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, resp)
}

func (s *Server) computeCurrentRebalanceResp() (clusterRebalancePlanResp, error) {
	cfg, err := s.dir.GetClusterHASettings()
	if err != nil {
		return clusterRebalancePlanResp{}, err
	}
	servers, err := s.dir.ListServers()
	if err != nil {
		return clusterRebalancePlanResp{}, err
	}
	assigns, err := s.dir.ListNodeMailboxAssignments()
	if err != nil {
		return clusterRebalancePlanResp{}, err
	}
	healthMap, err := s.mergedHealthSnapshotMap()
	if err != nil {
		return clusterRebalancePlanResp{}, err
	}
	pending, err := s.dir.CountPendingUndoSends()
	if err != nil {
		return clusterRebalancePlanResp{}, err
	}
	plan := cluster.ComputeRebalancePlan(servers, assigns, healthMap, cfg.RebalanceThresholdPct)
	return clusterRebalancePlanResp{
		Plan:                 plan,
		PendingUndoSends:     pending,
		AutoRebalanceEnabled: cfg.AutoRebalanceEnabled,
		LastRebalanceAt:      cfg.LastRebalanceAt,
	}, nil
}

func (s *Server) handleExecuteClusterRebalance(w http.ResponseWriter, r *http.Request) {
	var req clusterRebalanceExecReq
	if r.ContentLength > 0 {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
	}
	unlock, locked, err := s.dir.TryLock(r.Context(), directory.LockClusterRebalance)
	if err != nil {
		s.fail(w, "could not acquire rebalance lock", err, http.StatusInternalServerError)
		return
	}
	if !locked {
		http.Error(w, "cluster rebalance already in progress", http.StatusConflict)
		return
	}
	defer unlock()

	resp, err := s.executeRebalanceMoves(req.MaxMoves, claimsOf(r).Login)
	if err != nil {
		s.fail(w, "could not execute rebalance", err, http.StatusInternalServerError)
		return
	}
	s.auditClusterHA(r, "cluster.rebalance.execute", "cluster", map[string]int{"queued": len(resp.QueuedJobs)})
	writeJSON(w, resp)
}

func (s *Server) executeRebalanceMoves(maxMoves int, actor string) (clusterRebalanceExecResp, error) {
	cfg, err := s.dir.GetClusterHASettings()
	if err != nil {
		return clusterRebalanceExecResp{}, err
	}
	limit := resolveRebalanceLimit(maxMoves, cfg.RebalanceMaxConcurrent)
	planResp, err := s.computeCurrentRebalanceResp()
	if err != nil {
		return clusterRebalanceExecResp{}, err
	}
	queued, skipped := s.queueRebalanceBatch(planResp.Plan.Moves, limit, actor)
	if len(queued) > 0 {
		if rErr := s.dir.RecordLastRebalanceAt(time.Now().Unix()); rErr != nil {
			return clusterRebalanceExecResp{}, rErr
		}
	}
	return clusterRebalanceExecResp{
		QueuedJobs: queued,
		Skipped:    skipped,
		Plan:       planResp.Plan,
	}, nil
}

func resolveRebalanceLimit(requested, configured int) int {
	if requested > 0 {
		return min(requested, 20)
	}
	if configured > 0 {
		return configured
	}
	return 2
}

func (s *Server) queueRebalanceBatch(moves []cluster.RebalanceMove, limit int, actor string) ([]directory.MigrationJob, []string) {
	var queued []directory.MigrationJob
	var skipped []string
	for i := range moves {
		if len(queued) >= limit {
			break
		}
		mv := moves[i]
		plan, prob, vErr := s.validatePodMove(mv.Email, mv.TargetNode)
		if vErr != nil {
			skipped = append(skipped, mv.Email+": "+vErr.Error())
			continue
		}
		if prob != nil {
			skipped = append(skipped, mv.Email+": "+prob.Msg)
			continue
		}
		job, jobID, qErr := s.queuePodMoveJob(plan, false, actor)
		if qErr != nil || jobID <= 0 {
			errMsg := "failed to queue"
			if qErr != nil {
				errMsg = qErr.Error()
			}
			skipped = append(skipped, mv.Email+": "+errMsg)
			continue
		}
		queued = append(queued, job)
	}
	return queued, skipped
}

func parseNodeIDParam(w http.ResponseWriter, r *http.Request, name string) (int, bool) {
	id, err := strconv.Atoi(r.PathValue(name))
	if err != nil || id < 0 || id > 255 {
		http.Error(w, "invalid server node id", http.StatusBadRequest)
		return 0, false
	}
	return id, true
}

func (s *Server) auditClusterHA(r *http.Request, action, target string, details any) {
	s.recordAudit(r, directory.AuditEvent{
		Category:    "system",
		Action:      action,
		TargetType:  "cluster_ha",
		Target:      target,
		DetailsJSON: encodeSanitizedDetails(details),
	})
}

func (s *Server) handleUISaveClusterHASettings(w http.ResponseWriter, r *http.Request) {
	if cl, ok := s.uiAuthorized(w, r); !ok || cl.Login == "" {
		return
	}
	cfg, parseErr := clusterHAFromForm(r)
	if parseErr != "" {
		s.render(w, r, "servers-panel", s.serversPageData(r, parseErr, ""))
		return
	}
	if err := s.dir.SetClusterHASettings(cfg); err != nil {
		s.render(w, r, "servers-panel", s.serversPageData(r, s.notice("servers.haSaveFailed", err), ""))
		return
	}
	if s.clusterRouter != nil {
		if rErr := s.clusterRouter.RefreshHASettings(); rErr != nil && s.logger != nil {
			s.logger.Warn(logging.Admin, "cluster.ha.refresh", logging.Fields{"err": rErr.Error()})
		}
	}
	s.auditClusterHA(r, "cluster.ha_settings.update", "singleton", cfg)
	s.render(w, r, "servers-panel", s.serversPageData(r, "", "servers.haSaved"))
}

func clusterHAFromForm(r *http.Request) (directory.ClusterHASettings, string) {
	cfg := directory.DefaultClusterHASettings()
	fields := []struct {
		key string
		dst *int
	}{
		{"probe_interval_seconds", &cfg.ProbeIntervalSeconds},
		{"probe_timeout_ms", &cfg.ProbeTimeoutMS},
		{"failure_threshold", &cfg.FailureThreshold},
		{"recovery_cooldown_seconds", &cfg.RecoveryCooldownSeconds},
		{"half_open_max_probes", &cfg.HalfOpenMaxProbes},
		{"max_failover_lag_seconds", &cfg.MaxFailoverLagSeconds},
		{"rebalance_threshold_pct", &cfg.RebalanceThresholdPct},
		{"rebalance_cooldown_seconds", &cfg.RebalanceCooldownSeconds},
		{"rebalance_max_concurrent", &cfg.RebalanceMaxConcurrent},
	}
	for i := range fields {
		v, ok := parseRequiredIntField(r.PostFormValue(fields[i].key))
		if !ok {
			return directory.ClusterHASettings{}, "servers.haInvalid"
		}
		*fields[i].dst = v
	}
	cfg.AutoFailoverEnabled = r.PostFormValue("auto_failover_enabled") != ""
	cfg.AutoRebalanceEnabled = r.PostFormValue("auto_rebalance_enabled") != ""
	if err := directory.ValidateClusterHASettings(cfg); err != nil {
		return directory.ClusterHASettings{}, "servers.haInvalid"
	}
	return cfg, ""
}

func parseRequiredIntField(raw string) (int, bool) {
	v, err := strconv.Atoi(strings.TrimSpace(raw))
	return v, err == nil
}

func (s *Server) handleUIProbeClusterHealth(w http.ResponseWriter, r *http.Request) {
	if cl, ok := s.uiAuthorized(w, r); !ok || cl.Login == "" {
		return
	}
	if s.clusterRouter == nil {
		s.render(w, r, "servers-panel", s.serversPageData(r, "servers.haRouterMissing", ""))
		return
	}
	snaps := s.clusterRouter.ProbeAll(r.Context())
	s.auditClusterHA(r, "cluster.health.probe", "all", map[string]int{"nodes": len(snaps)})
	s.render(w, r, "servers-panel", s.serversPageData(r, "", "servers.haProbed"))
}

func (s *Server) handleUIResetNodeCircuit(w http.ResponseWriter, r *http.Request) {
	if cl, ok := s.uiAuthorized(w, r); !ok || cl.Login == "" {
		return
	}
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil || id < 0 || id > 255 {
		s.render(w, r, "servers-panel", s.serversPageData(r, "servers.invalidID", ""))
		return
	}
	if rErr := s.resetNodeCircuitState(id); rErr != nil {
		s.render(w, r, "servers-panel", s.serversPageData(r, s.notice("servers.haResetFailed", rErr), ""))
		return
	}
	s.auditClusterHA(r, "cluster.circuit.reset", strconv.Itoa(id), map[string]int{"node_id": id})
	s.render(w, r, "servers-panel", s.serversPageData(r, "", "servers.haCircuitReset"))
}

func (s *Server) handleUIExecuteClusterRebalance(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	unlock, locked, err := s.dir.TryLock(r.Context(), directory.LockClusterRebalance)
	if err != nil || !locked {
		s.render(w, r, "servers-panel", s.serversPageData(r, "servers.rebalanceBusy", ""))
		return
	}
	defer unlock()
	resp, rErr := s.executeRebalanceMoves(0, cl.Login)
	if rErr != nil {
		s.render(w, r, "servers-panel", s.serversPageData(r, s.notice("servers.rebalanceFailed", rErr), ""))
		return
	}
	s.auditClusterHA(r, "cluster.rebalance.execute", "cluster", map[string]int{"queued": len(resp.QueuedJobs)})
	s.render(w, r, "servers-panel", s.serversPageData(r, "", "servers.rebalanceQueued"))
}
