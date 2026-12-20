package admin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/observability"
)

// ErrPodDrainTimeout indicates queued work remained when the drain timeout elapsed.
var ErrPodDrainTimeout = errors.New("admin: pod drain timed out with remaining work")

// PodDrainOptions controls one controlled pod drain workflow.
type PodDrainOptions struct {
	NodeID             int    `json:"node_id"`
	Reason             string `json:"reason"`
	Actor              string `json:"actor"`
	TimeoutSeconds     int    `json:"timeout_seconds"`
	EvacuateMailboxes  bool   `json:"evacuate_mailboxes"`
	IgnoreDeferredMail bool   `json:"ignore_deferred_mail"`
	Force              bool   `json:"force"`
}

// PodDrainQueueCounts summarizes outstanding work blocking planned maintenance on one pod.
type PodDrainQueueCounts struct {
	RelayPending  int `json:"relay_pending"`
	RelayDeferred int `json:"relay_deferred"`
	UndoSend      int `json:"undo_send"`
	Migrations    int `json:"migrations"`
	AdminTasks    int `json:"admin_tasks"`
	DAGActive     int `json:"dag_active"`
}

// PodDrainStatusView reports current drain state, queue counts, and history for one pod.
type PodDrainStatusView struct {
	Server          directory.Server         `json:"server"`
	Counts          PodDrainQueueCounts      `json:"counts"`
	ActiveDAGCopies []directory.DAGStoreCopy `json:"active_dag_copies"`
	RecentRuns      []directory.PodDrainRun  `json:"recent_runs"`
}

type drainReqPayload struct {
	Reason             string `json:"reason"`
	TimeoutSeconds     int    `json:"timeout_seconds"`
	EvacuateMailboxes  bool   `json:"evacuate_mailboxes"`
	IgnoreDeferredMail bool   `json:"ignore_deferred_mail"`
	Force              bool   `json:"force"`
}

func (s *Server) registerPodDrainRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/cluster/nodes/{id}/drain", s.protect(s.requireSystem(s.handleGetPodDrainStatus)))
	mux.Handle("POST /admin/cluster/nodes/{id}/drain", s.protect(s.requireSystem(s.handleDrainPod)))
	mux.Handle("POST /admin/cluster/nodes/{id}/resume", s.protect(s.requireSystem(s.handleResumePod)))
	mux.Handle("GET /admin/cluster/drains", s.protect(s.requireSystem(s.handleListPodDrains)))
	mux.HandleFunc("POST /admin/ui/cluster/nodes/{id}/drain", s.handleUIDrainPod)
	mux.HandleFunc("POST /admin/ui/cluster/nodes/{id}/resume", s.handleUIResumePod)
}

func (s *Server) handleGetPodDrainStatus(w http.ResponseWriter, r *http.Request) {
	id, ok := parseNodeIDParam(w, r, "id")
	if !ok {
		return
	}
	view, found, err := s.BuildPodDrainStatusView(r.Context(), id)
	if err != nil {
		s.fail(w, "could not load pod drain status", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no such server", http.StatusNotFound)
		return
	}
	writeJSON(w, view)
}

func (s *Server) handleDrainPod(w http.ResponseWriter, r *http.Request) {
	id, ok := parseNodeIDParam(w, r, "id")
	if !ok {
		return
	}
	var req drainReqPayload
	if r.ContentLength > 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8*1024)).Decode(&req); err != nil {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
	}
	if req.TimeoutSeconds < 0 || req.TimeoutSeconds > 3600 {
		http.Error(w, "timeout_seconds must be 0..3600", http.StatusBadRequest)
		return
	}
	opts := PodDrainOptions{
		NodeID:             id,
		Reason:             strings.TrimSpace(req.Reason),
		Actor:              claimsOf(r).Login,
		TimeoutSeconds:     req.TimeoutSeconds,
		EvacuateMailboxes:  req.EvacuateMailboxes,
		IgnoreDeferredMail: req.IgnoreDeferredMail,
		Force:              req.Force,
	}
	run, err := s.ExecutePodDrain(r.Context(), opts)
	if errors.Is(err, errPodNotFound) {
		http.Error(w, "no such server", http.StatusNotFound)
		return
	}
	if errors.Is(err, errPodDrainBusy) {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	s.auditClusterHA(r, "cluster.pod.drain", strconv.Itoa(id), run)
	if errors.Is(err, ErrPodDrainTimeout) {
		writeJSONStatus(w, http.StatusConflict, run)
		return
	}
	if err != nil {
		s.fail(w, "pod drain failed", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, run)
}

func (s *Server) handleResumePod(w http.ResponseWriter, r *http.Request) {
	id, ok := parseNodeIDParam(w, r, "id")
	if !ok {
		return
	}
	srv, err := s.ResumePodFromMaintenance(r.Context(), id, claimsOf(r).Login)
	if errors.Is(err, errPodNotFound) {
		http.Error(w, "no such server", http.StatusNotFound)
		return
	}
	if err != nil {
		s.fail(w, "could not resume pod", err, http.StatusInternalServerError)
		return
	}
	s.auditClusterHA(r, "cluster.pod.resume", strconv.Itoa(id), map[string]any{"node_id": id, "drain_state": srv.DrainState})
	writeJSON(w, srv)
}

func (s *Server) handleListPodDrains(w http.ResponseWriter, r *http.Request) {
	var nodePtr *int
	if rawNode := strings.TrimSpace(r.URL.Query().Get("node_id")); rawNode != "" {
		nid, err := strconv.Atoi(rawNode)
		if err != nil || nid < 0 || nid > 255 {
			http.Error(w, "invalid node_id", http.StatusBadRequest)
			return
		}
		nodePtr = &nid
	}
	limit := 50
	if rawLim := strings.TrimSpace(r.URL.Query().Get("limit")); rawLim != "" {
		n, err := strconv.Atoi(rawLim)
		if err != nil || n < 1 || n > 200 {
			http.Error(w, "invalid limit", http.StatusBadRequest)
			return
		}
		limit = n
	}
	runs, err := s.dir.ListPodDrainRuns(nodePtr, limit)
	if err != nil {
		s.fail(w, "could not list pod drains", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"runs": runs})
}

func (s *Server) handleUIDrainPod(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil || id < 0 || id > 255 {
		s.render(w, r, "servers-panel", s.serversPageData(r, "servers.invalidID", ""))
		return
	}
	timeout := parseUIDrainTimeout(r.PostFormValue("timeout_seconds"))
	run, dErr := s.ExecutePodDrain(r.Context(), PodDrainOptions{
		NodeID:             id,
		Reason:             strings.TrimSpace(r.PostFormValue("reason")),
		Actor:              cl.Login,
		TimeoutSeconds:     timeout,
		EvacuateMailboxes:  r.PostFormValue("evacuate_mailboxes") != "",
		IgnoreDeferredMail: r.PostFormValue("ignore_deferred_mail") != "",
		Force:              r.PostFormValue("force") != "",
	})
	s.auditClusterHA(r, "cluster.pod.drain", strconv.Itoa(id), run)
	if dErr != nil {
		s.render(w, r, "servers-panel", s.serversPageData(r, s.notice("servers.drainFailed", dErr), ""))
		return
	}
	s.render(w, r, "servers-panel", s.serversPageData(r, "", "servers.drainCompleted"))
}

func parseUIDrainTimeout(raw string) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n <= 0 || n > 3600 {
		return 60
	}
	return n
}

func (s *Server) handleUIResumePod(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil || id < 0 || id > 255 {
		s.render(w, r, "servers-panel", s.serversPageData(r, "servers.invalidID", ""))
		return
	}
	if _, rErr := s.ResumePodFromMaintenance(r.Context(), id, cl.Login); rErr != nil {
		s.render(w, r, "servers-panel", s.serversPageData(r, s.notice("servers.resumeFailed", rErr), ""))
		return
	}
	s.auditClusterHA(r, "cluster.pod.resume", strconv.Itoa(id), map[string]any{"node_id": id})
	s.render(w, r, "servers-panel", s.serversPageData(r, "", "servers.podResumed"))
}

var (
	errPodNotFound  = errors.New("admin: server node not found")
	errPodDrainBusy = errors.New("admin: pod drain already in progress")
)

// BuildPodDrainStatusView gathers current state, queue counts, active DAG copies, and recent runs.
func (s *Server) BuildPodDrainStatusView(ctx context.Context, nodeID int) (PodDrainStatusView, bool, error) {
	srv, found, err := s.dir.GetServer(nodeID)
	if err != nil || !found {
		return PodDrainStatusView{}, found, err
	}
	counts, activeDAG, err := s.collectPodDrainCounts(ctx, nodeID)
	if err != nil {
		return PodDrainStatusView{}, true, err
	}
	runs, err := s.dir.ListPodDrainRuns(&nodeID, 20)
	if err != nil {
		return PodDrainStatusView{}, true, err
	}
	return PodDrainStatusView{
		Server:          srv,
		Counts:          counts,
		ActiveDAGCopies: activeDAG,
		RecentRuns:      runs,
	}, true, nil
}

// ExecutePodDrain marks nodeID draining, performs DAG switchovers, optionally queues
// mailbox evacuations, waits for queues to clear, and enters maintenance mode.
func (s *Server) ExecutePodDrain(ctx context.Context, opts PodDrainOptions) (directory.PodDrainRun, error) {
	if _, found, err := s.dir.GetServer(opts.NodeID); err != nil {
		return directory.PodDrainRun{}, err
	} else if !found {
		return directory.PodDrainRun{}, errPodNotFound
	}
	if opts.TimeoutSeconds <= 0 {
		opts.TimeoutSeconds = 300
	}
	lockName := directory.NodeLockName(directory.LockPodDrain, opts.NodeID)
	unlock, locked, err := s.dir.TryLock(ctx, lockName)
	if err != nil {
		return directory.PodDrainRun{}, err
	}
	if !locked {
		return directory.PodDrainRun{}, errPodDrainBusy
	}
	defer unlock()
	return s.runLockedPodDrain(ctx, opts)
}

func (s *Server) runLockedPodDrain(ctx context.Context, opts PodDrainOptions) (directory.PodDrainRun, error) {
	run := directory.PodDrainRun{
		NodeID:             opts.NodeID,
		Status:             directory.PodDrainStatusDraining,
		Reason:             opts.Reason,
		Actor:              opts.Actor,
		EvacuateMailboxes:  opts.EvacuateMailboxes,
		IgnoreDeferredMail: opts.IgnoreDeferredMail,
		Forced:             opts.Force,
		TimeoutSeconds:     opts.TimeoutSeconds,
		LastStep:           "draining",
		StartedAt:          time.Now().Unix(),
	}
	if err := s.dir.SetServerDrainState(opts.NodeID, directory.PodDrainStateDraining, opts.Reason, opts.Actor); err != nil {
		return run, err
	}
	s.refreshDrainRouterAndGauges()
	runID, err := s.dir.CreatePodDrainRun(run)
	if err != nil {
		return run, err
	}
	run.ID = runID
	s.emitPodDrainWebhook(directory.WebhookEventClusterPodDrainStarted, opts.NodeID, run)
	return s.advancePodDrainSteps(ctx, opts, run)
}

func (s *Server) advancePodDrainSteps(ctx context.Context, opts PodDrainOptions, run directory.PodDrainRun) (directory.PodDrainRun, error) {
	switched, swErr := s.switchoverActiveDAGCopies(ctx, opts.NodeID, opts.Actor)
	run.DAGSwitched = switched
	run.LastStep = "dag_switchover"
	if swErr != nil && !opts.Force {
		return s.failPodDrainRun(run, swErr)
	}
	if opts.EvacuateMailboxes {
		evac, evErr := s.evacuateNodeMailboxes(opts.NodeID, opts.Actor)
		run.MailboxesEvacuated = evac
		run.LastStep = "evacuate_mailboxes"
		if evErr != nil && !opts.Force {
			return s.failPodDrainRun(run, evErr)
		}
	}
	return s.waitAndFinalizePodDrain(ctx, opts, run)
}

func (s *Server) waitAndFinalizePodDrain(ctx context.Context, opts PodDrainOptions, run directory.PodDrainRun) (directory.PodDrainRun, error) {
	poll := s.effectiveDrainPoll()
	deadline := time.Now().Add(time.Duration(opts.TimeoutSeconds) * time.Second)
	for {
		s.flushPodRelay(ctx, opts.NodeID)
		counts, _, cErr := s.collectPodDrainCounts(ctx, opts.NodeID)
		if cErr != nil && !opts.Force {
			return s.failPodDrainRun(run, cErr)
		}
		applyCountsToDrainRun(&run, counts)
		if drainQueuesClear(counts, opts.IgnoreDeferredMail) {
			return s.completePodDrainRun(opts, run, "maintenance", false)
		}
		if time.Now().After(deadline) {
			if opts.Force {
				return s.completePodDrainRun(opts, run, "maintenance_forced", true)
			}
			return s.failPodDrainRun(run, ErrPodDrainTimeout)
		}
		if sErr := sleepDrainPoll(ctx, poll); sErr != nil {
			if opts.Force {
				return s.completePodDrainRun(opts, run, "maintenance_forced", true)
			}
			return s.failPodDrainRun(run, sErr)
		}
	}
}

func (s *Server) effectiveDrainPoll() time.Duration {
	if s.drainPollInterval > 0 {
		return s.drainPollInterval
	}
	return time.Second
}

func sleepDrainPoll(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func applyCountsToDrainRun(run *directory.PodDrainRun, c PodDrainQueueCounts) {
	run.RemainingRelay = c.RelayPending
	run.RemainingDeferred = c.RelayDeferred
	run.RemainingUndoSend = c.UndoSend
	run.RemainingMigrations = c.Migrations
	run.RemainingTasks = c.AdminTasks
	run.RemainingDAGActive = c.DAGActive
}

func drainQueuesClear(c PodDrainQueueCounts, ignoreDeferred bool) bool {
	if c.RelayPending > 0 || c.UndoSend > 0 || c.Migrations > 0 || c.AdminTasks > 0 {
		return false
	}
	if !ignoreDeferred && c.RelayDeferred > 0 {
		return false
	}
	return true
}

func (s *Server) completePodDrainRun(opts PodDrainOptions, run directory.PodDrainRun, step string, forced bool) (directory.PodDrainRun, error) {
	if err := s.dir.SetServerDrainState(opts.NodeID, directory.PodDrainStateMaintenance, opts.Reason, opts.Actor); err != nil {
		return run, err
	}
	run.Status = directory.PodDrainStatusCompleted
	run.Forced = forced
	run.LastStep = step
	run.ErrorMessage = ""
	run.FinishedAt = time.Now().Unix()
	if err := s.dir.UpdatePodDrainRun(run); err != nil {
		return run, err
	}
	s.refreshDrainRouterAndGauges()
	outcome := "completed"
	if forced {
		outcome = "forced"
	}
	observability.RecordPodDrain(outcome)
	s.emitPodDrainWebhook(directory.WebhookEventClusterPodMaintenanceEntered, opts.NodeID, run)
	return run, nil
}

func (s *Server) failPodDrainRun(run directory.PodDrainRun, err error) (directory.PodDrainRun, error) {
	run.Status = directory.PodDrainStatusFailed
	run.ErrorMessage = err.Error()
	run.FinishedAt = time.Now().Unix()
	if uErr := s.dir.UpdatePodDrainRun(run); uErr != nil && s.logger != nil {
		s.logger.Warn(logging.Admin, "cluster.pod.drain_update_fail", logging.Fields{"run_id": run.ID, "err": uErr.Error()})
	}
	s.refreshDrainRouterAndGauges()
	observability.RecordPodDrain("failed")
	s.emitPodDrainWebhook(directory.WebhookEventClusterPodDrainFailed, run.NodeID, run)
	return run, err
}

// ResumePodFromMaintenance restores a draining or maintenance pod back to active traffic.
func (s *Server) ResumePodFromMaintenance(ctx context.Context, nodeID int, actor string) (directory.Server, error) {
	if err := ctx.Err(); err != nil {
		return directory.Server{}, err
	}
	srv, found, err := s.dir.GetServer(nodeID)
	if err != nil {
		return directory.Server{}, err
	}
	if !found {
		return directory.Server{}, errPodNotFound
	}
	if err := s.dir.SetServerDrainState(nodeID, directory.PodDrainStateActive, "", ""); err != nil {
		return directory.Server{}, err
	}
	if err := s.resetNodeCircuitState(nodeID); err != nil {
		return directory.Server{}, err
	}
	if err := s.dir.MarkPodDrainRunsResumed(nodeID, time.Now().Unix()); err != nil {
		return directory.Server{}, err
	}
	s.refreshDrainRouterAndGauges()
	s.emitPodDrainWebhook(directory.WebhookEventClusterPodResumed, nodeID, map[string]any{"node_id": nodeID, "actor": actor})
	updated, ok, gErr := s.dir.GetServer(nodeID)
	if gErr != nil || !ok {
		srv.DrainState = directory.PodDrainStateActive
		return srv, nil
	}
	return updated, nil
}

func (s *Server) switchoverActiveDAGCopies(ctx context.Context, nodeID int, actor string) (int, error) {
	if s.replEngine == nil {
		return 0, nil
	}
	active, err := s.dir.ListDAGCopies(directory.DAGCopyFilter{NodeID: &nodeID, Role: directory.DAGRoleActive})
	if err != nil {
		return 0, err
	}
	if len(active) == 0 {
		return 0, nil
	}
	servers, err := s.dir.ListServers()
	if err != nil {
		return 0, err
	}
	activeSet := activeServerIDMap(servers, nodeID)
	switched := 0
	for i := range active {
		target, ok := s.findSwitchoverTarget(active[i].StoreKey, nodeID, activeSet)
		if !ok {
			continue
		}
		if _, sErr := s.replEngine.Switchover(ctx, active[i].StoreKey, target, actor); sErr != nil {
			return switched, sErr
		}
		switched++
	}
	return switched, nil
}

func activeServerIDMap(servers []directory.Server, excludeID int) map[int]bool {
	out := make(map[int]bool, len(servers))
	for i := range servers {
		srv := servers[i]
		if srv.ID != excludeID && srv.Enabled && directory.NormalizePodDrainState(srv.DrainState) == directory.PodDrainStateActive {
			out[srv.ID] = true
		}
	}
	return out
}

func (s *Server) findSwitchoverTarget(storeKey string, excludeID int, activeServers map[int]bool) (int, bool) {
	copies, err := s.dir.GetDAGCopiesForStore(storeKey)
	if err != nil {
		return 0, false
	}
	bestNode := -1
	bestLag := int(1<<31 - 1)
	for i := range copies {
		c := copies[i]
		if c.NodeID == excludeID || c.Role != directory.DAGRolePassive || !activeServers[c.NodeID] {
			continue
		}
		if c.CopyStatus == directory.DAGCopyFenced || c.CopyStatus == directory.DAGCopyFailed {
			continue
		}
		if c.LagSeconds < bestLag {
			bestLag = c.LagSeconds
			bestNode = c.NodeID
		}
	}
	if bestNode < 0 {
		return 0, false
	}
	return bestNode, true
}

func (s *Server) evacuateNodeMailboxes(nodeID int, actor string) (int, error) {
	servers, err := s.dir.ListServers()
	if err != nil {
		return 0, err
	}
	targets := sortedActiveServerIDs(servers, nodeID)
	if len(targets) == 0 {
		return 0, errors.New("admin: no active target pod available for mailbox evacuation")
	}
	assigns, err := s.dir.ListNodeMailboxAssignments()
	if err != nil {
		return 0, err
	}
	queued := 0
	for i := range assigns {
		a := assigns[i]
		if a.Homeserver != nodeID {
			continue
		}
		target := targets[queued%len(targets)]
		plan, prob, vErr := s.validatePodMove(a.Username, target)
		if vErr != nil || prob != nil {
			continue
		}
		if _, jid, qErr := s.queuePodMoveJob(plan, false, actor); qErr == nil && jid > 0 {
			queued++
		}
	}
	return queued, nil
}

func sortedActiveServerIDs(servers []directory.Server, excludeID int) []int {
	var out []int
	for i := range servers {
		srv := servers[i]
		if srv.ID != excludeID && srv.Enabled && directory.NormalizePodDrainState(srv.DrainState) == directory.PodDrainStateActive {
			out = append(out, srv.ID)
		}
	}
	sort.Ints(out)
	return out
}

func (s *Server) collectPodDrainCounts(ctx context.Context, nodeID int) (PodDrainQueueCounts, []directory.DAGStoreCopy, error) {
	var c PodDrainQueueCounts
	if p, d, rErr := s.readPodRelayCounts(ctx, nodeID); rErr == nil {
		c.RelayPending = p
		c.RelayDeferred = d
	}
	var err error
	if c.UndoSend, err = s.dir.CountPendingUndoSendsForNode(nodeID); err != nil {
		return c, nil, err
	}
	if c.Migrations, err = s.dir.CountActiveMigrationsForNode(nodeID); err != nil {
		return c, nil, err
	}
	if c.AdminTasks, err = s.dir.CountPendingAdminTasks(); err != nil {
		return c, nil, err
	}
	activeDAG, err := s.dir.ListDAGCopies(directory.DAGCopyFilter{NodeID: &nodeID, Role: directory.DAGRoleActive})
	if err != nil {
		return c, nil, err
	}
	c.DAGActive = len(activeDAG)
	return c, activeDAG, nil
}

func (s *Server) readPodRelayCounts(ctx context.Context, nodeID int) (pending, deferred int, err error) {
	if nodeID == s.nodeID && s.mailq != nil {
		st, sErr := s.mailq.Stats()
		if sErr != nil {
			return 0, 0, sErr
		}
		return st.Pending + st.Interrupted, st.Deferred + st.Held, nil
	}
	if s.bridge != nil && nodeID != s.nodeID {
		resp, bErr := s.bridge.AdminDrainStatus(ctx, nodeID)
		if bErr != nil {
			return 0, 0, bErr
		}
		return resp.RelayPending, resp.RelayDeferred, nil
	}
	return 0, 0, nil
}

func (s *Server) flushPodRelay(ctx context.Context, nodeID int) {
	if nodeID == s.nodeID && s.mailq != nil {
		s.flushLocalPodRelay()
		return
	}
	if s.bridge != nil && nodeID != s.nodeID {
		if _, err := s.bridge.AdminDrainFlush(ctx, nodeID); err != nil && s.logger != nil {
			s.logger.Warn(logging.Admin, "cluster.pod.remote_flush_fail", logging.Fields{"node_id": nodeID, "err": err.Error()})
		}
	}
}

func (s *Server) flushLocalPodRelay() {
	entries, err := s.mailq.List()
	if err != nil {
		if s.logger != nil {
			s.logger.Warn(logging.Admin, "cluster.pod.relay_list_fail", logging.Fields{"err": err.Error()})
		}
		return
	}
	for i := range entries {
		if rErr := s.mailq.RetryNow(entries[i].RecipientID); rErr != nil && s.logger != nil {
			s.logger.Warn(logging.Admin, "cluster.pod.relay_flush_fail", logging.Fields{"id": entries[i].RecipientID, "err": rErr.Error()})
		}
	}
}

func (s *Server) refreshDrainRouterAndGauges() {
	if s.clusterRouter != nil {
		if err := s.clusterRouter.Refresh(); err != nil && s.logger != nil {
			s.logger.Warn(logging.Admin, "cluster.pod.router_refresh_fail", logging.Fields{"err": err.Error()})
		}
	}
	if draining, maint, err := s.dir.CountServersByDrainState(); err == nil {
		observability.SetClusterDrainGauges(draining, maint)
	}
}

type podDrainWebhookEmitter interface {
	EmitWebhookEvent(ev directory.WebhookEvent)
}

func (s *Server) emitPodDrainWebhook(eventType string, nodeID int, payload any) {
	em, ok := s.dir.(podDrainWebhookEmitter)
	if !ok {
		return
	}
	data := map[string]any{"node_id": nodeID}
	if raw, err := json.Marshal(payload); err == nil {
		if uErr := json.Unmarshal(raw, &data); uErr != nil {
			data["node_id"] = nodeID
		}
	}
	em.EmitWebhookEvent(directory.WebhookEvent{
		EventType: eventType,
		DomainID:  0,
		Actor:     "admin",
		Data:      data,
	})
}
