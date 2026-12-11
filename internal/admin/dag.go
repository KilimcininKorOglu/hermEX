package admin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

type dagPolicyReq struct {
	ID                   int64  `json:"id"`
	Name                 string `json:"name"`
	ScopeType            string `json:"scope_type"`
	DomainID             int64  `json:"domain_id"`
	Enabled              *bool  `json:"enabled"`
	TargetNodes          []int  `json:"target_nodes"`
	CopyCount            int    `json:"copy_count"`
	SyncIntervalSeconds  int    `json:"sync_interval_seconds"`
	IncludePrimary       *bool  `json:"include_primary"`
	IncludeArchive       *bool  `json:"include_archive"`
	IncludePublicFolders *bool  `json:"include_public_folders"`
}

type dagSyncReq struct {
	StoreKey   string `json:"store_key"`
	TargetNode *int   `json:"target_node"`
	ForceSeed  bool   `json:"force_seed"`
}

type dagSwitchoverReq struct {
	StoreKey   string `json:"store_key"`
	TargetNode int    `json:"target_node"`
}

type dagFailoverReq struct {
	StoreKey   string `json:"store_key"`
	TargetNode *int   `json:"target_node"`
	Force      bool   `json:"force"`
	Reason     string `json:"reason"`
}

type dagReseedReq struct {
	StoreKey   string `json:"store_key"`
	TargetNode int    `json:"target_node"`
}

func (s *Server) handleListDAGPolicies(w http.ResponseWriter, r *http.Request) {
	if r == nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	list, err := s.dir.ListDAGPolicies()
	if err != nil {
		s.fail(w, "could not list dag policies", err, http.StatusInternalServerError)
		return
	}
	if list == nil {
		list = []directory.DAGPolicy{}
	}
	writeJSON(w, list)
}

func (s *Server) handleUpsertDAGPolicy(w http.ResponseWriter, r *http.Request) {
	var req dagPolicyReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	pol := dagPolicyFromReq(req)
	id, err := s.dir.UpsertDAGPolicy(pol)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.reconcileDAGBestEffort(r.Context())
	saved, ok, gErr := s.dir.GetDAGPolicy(id)
	if gErr != nil || !ok {
		pol.ID = id
		saved = pol
	}
	s.auditDAG(r, "dag.policy.upsert", strconv.FormatInt(id, 10), saved)
	writeJSONStatus(w, http.StatusCreated, saved)
}

func dagPolicyFromReq(req dagPolicyReq) directory.DAGPolicy {
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	incPri := true
	if req.IncludePrimary != nil {
		incPri = *req.IncludePrimary
	}
	incArch := true
	if req.IncludeArchive != nil {
		incArch = *req.IncludeArchive
	}
	incPub := true
	if req.IncludePublicFolders != nil {
		incPub = *req.IncludePublicFolders
	}
	interval := req.SyncIntervalSeconds
	if interval == 0 {
		interval = 30
	}
	copies := req.CopyCount
	if copies == 0 {
		copies = 2
	}
	return directory.DAGPolicy{
		ID:                   req.ID,
		Name:                 req.Name,
		ScopeType:            req.ScopeType,
		DomainID:             req.DomainID,
		Enabled:              enabled,
		TargetNodes:          req.TargetNodes,
		CopyCount:            copies,
		SyncIntervalSeconds:  interval,
		IncludePrimary:       incPri,
		IncludeArchive:       incArch,
		IncludePublicFolders: incPub,
	}
}

func (s *Server) reconcileDAGBestEffort(ctx context.Context) {
	if s.replEngine == nil {
		return
	}
	if err := s.replEngine.ReconcileCopies(ctx); err != nil && s.logger != nil {
		s.logger.Warn("admin", "dag.reconcile.warn", map[string]any{"err": err.Error()})
	}
}

func (s *Server) handleDeleteDAGPolicy(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid dag policy id", http.StatusBadRequest)
		return
	}
	deleted, err := s.dir.DeleteDAGPolicy(id)
	if err != nil {
		s.fail(w, "could not delete dag policy", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "no such dag policy", http.StatusNotFound)
		return
	}
	s.reconcileDAGBestEffort(r.Context())
	s.auditDAG(r, "dag.policy.delete", strconv.FormatInt(id, 10), nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListDAGCopies(w http.ResponseWriter, r *http.Request) {
	flt, ok := parseDAGCopyFilter(w, r)
	if !ok {
		return
	}
	copies, err := s.dir.ListDAGCopies(flt)
	if err != nil {
		s.fail(w, "could not list dag copies", err, http.StatusInternalServerError)
		return
	}
	if copies == nil {
		copies = []directory.DAGStoreCopy{}
	}
	writeJSON(w, copies)
}

func parseDAGCopyFilter(w http.ResponseWriter, r *http.Request) (directory.DAGCopyFilter, bool) {
	q := r.URL.Query()
	flt := directory.DAGCopyFilter{
		StoreKey:  strings.TrimSpace(q.Get("store_key")),
		StoreKind: strings.TrimSpace(q.Get("store_kind")),
		Role:      strings.TrimSpace(q.Get("role")),
		Status:    strings.TrimSpace(q.Get("status")),
	}
	if rawNode := strings.TrimSpace(q.Get("node_id")); rawNode != "" {
		nid, err := strconv.Atoi(rawNode)
		if err != nil || nid < 0 || nid > 255 {
			http.Error(w, "invalid node_id filter", http.StatusBadRequest)
			return directory.DAGCopyFilter{}, false
		}
		flt.NodeID = &nid
	}
	return flt, true
}

func (s *Server) handleSyncDAGCopy(w http.ResponseWriter, r *http.Request) {
	if s.replEngine == nil {
		http.Error(w, "dag replication engine unavailable", http.StatusServiceUnavailable)
		return
	}
	var req dagSyncReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if !validStoreKeyInput(req.StoreKey) {
		http.Error(w, "invalid store_key", http.StatusBadRequest)
		return
	}
	targetNode := -1
	if req.TargetNode != nil {
		targetNode = *req.TargetNode
	}
	cn, bytesN, err := s.replEngine.SyncStoreCopies(r.Context(), req.StoreKey, targetNode, req.ForceSeed)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.auditDAG(r, "dag.copy.sync", req.StoreKey, map[string]any{"target_node": targetNode, "force_seed": req.ForceSeed, "cn": cn, "bytes": bytesN})
	writeJSON(w, map[string]any{"store_key": req.StoreKey, "synced_cn": cn, "bytes": bytesN})
}

func (s *Server) handleSwitchoverDAGCopy(w http.ResponseWriter, r *http.Request) {
	if s.replEngine == nil {
		http.Error(w, "dag replication engine unavailable", http.StatusServiceUnavailable)
		return
	}
	var req dagSwitchoverReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if !validStoreKeyInput(req.StoreKey) || req.TargetNode < 0 || req.TargetNode > 255 {
		http.Error(w, "invalid store_key or target_node", http.StatusBadRequest)
		return
	}
	ev, err := s.replEngine.Switchover(r.Context(), req.StoreKey, req.TargetNode, claimsOf(r).Login)
	if err != nil {
		writeDAGActionErr(w, err)
		return
	}
	s.auditDAG(r, "dag.switchover", req.StoreKey, ev)
	writeJSON(w, ev)
}

func (s *Server) handleFailoverDAGCopy(w http.ResponseWriter, r *http.Request) {
	if s.replEngine == nil {
		http.Error(w, "dag replication engine unavailable", http.StatusServiceUnavailable)
		return
	}
	var req dagFailoverReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if !validStoreKeyInput(req.StoreKey) {
		http.Error(w, "invalid store_key", http.StatusBadRequest)
		return
	}
	targetNode := -1
	if req.TargetNode != nil {
		targetNode = *req.TargetNode
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "operator failover"
	}
	ev, err := s.replEngine.Failover(r.Context(), req.StoreKey, targetNode, req.Force, reason, claimsOf(r).Login)
	if err != nil {
		writeDAGActionErr(w, err)
		return
	}
	s.auditDAG(r, "dag.failover", req.StoreKey, ev)
	writeJSON(w, ev)
}

func (s *Server) handleReseedDAGCopy(w http.ResponseWriter, r *http.Request) {
	if s.replEngine == nil {
		http.Error(w, "dag replication engine unavailable", http.StatusServiceUnavailable)
		return
	}
	var req dagReseedReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if !validStoreKeyInput(req.StoreKey) || req.TargetNode < 0 || req.TargetNode > 255 {
		http.Error(w, "invalid store_key or target_node", http.StatusBadRequest)
		return
	}
	cn, err := s.replEngine.Reseed(r.Context(), req.StoreKey, req.TargetNode, claimsOf(r).Login)
	if err != nil {
		writeDAGActionErr(w, err)
		return
	}
	s.auditDAG(r, "dag.reseed", req.StoreKey, map[string]any{"target_node": req.TargetNode, "cn": cn})
	writeJSON(w, map[string]any{"store_key": req.StoreKey, "target_node": req.TargetNode, "synced_cn": cn})
}

func (s *Server) handleListDAGEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := 50
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed <= 0 || parsed > 500 {
			http.Error(w, "invalid limit", http.StatusBadRequest)
			return
		}
		limit = parsed
	}
	events, err := s.dir.ListDAGFailoverEvents(strings.TrimSpace(q.Get("store_key")), limit)
	if err != nil {
		s.fail(w, "could not list dag events", err, http.StatusInternalServerError)
		return
	}
	if events == nil {
		events = []directory.DAGFailoverEvent{}
	}
	writeJSON(w, events)
}

func validStoreKeyInput(key string) bool {
	kind, owner, ok := directory.ParseStoreKey(key)
	return ok && kind != "" && owner != ""
}

func writeDAGActionErr(w http.ResponseWriter, err error) {
	if errors.Is(err, directory.ErrDAGGenerationConflict) {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	http.Error(w, err.Error(), http.StatusBadRequest)
}

func (s *Server) auditDAG(r *http.Request, action, target string, details any) {
	s.recordAudit(r, directory.AuditEvent{
		Category:    "system",
		Action:      action,
		TargetType:  "dag_replication",
		Target:      target,
		DetailsJSON: encodeSanitizedDetails(details),
	})
}

func (s *Server) handleUIUpsertDAGPolicy(w http.ResponseWriter, r *http.Request) {
	if cl, ok := s.uiAuthorized(w, r); !ok || cl.Login == "" {
		return
	}
	pol, parseErr := dagPolicyFromForm(r)
	if parseErr != "" {
		s.render(w, r, "servers-panel", s.serversPageData(r, parseErr, ""))
		return
	}
	id, err := s.dir.UpsertDAGPolicy(pol)
	if err != nil {
		s.render(w, r, "servers-panel", s.serversPageData(r, s.notice("servers.dagPolicySaveFailed", err), ""))
		return
	}
	s.reconcileDAGBestEffort(r.Context())
	s.auditDAG(r, "dag.policy.upsert", strconv.FormatInt(id, 10), pol)
	s.render(w, r, "servers-panel", s.serversPageData(r, "", "servers.dagPolicySaved"))
}

func dagPolicyFromForm(r *http.Request) (directory.DAGPolicy, string) {
	copies, okCopies := parseRequiredIntField(r.PostFormValue("copy_count"))
	interval, okInt := parseRequiredIntField(r.PostFormValue("sync_interval_seconds"))
	nodes, okNodes := parseNodeListCSV(r.PostFormValue("target_nodes"))
	if !okCopies || !okInt || !okNodes {
		return directory.DAGPolicy{}, "servers.dagPolicyInvalid"
	}
	var domID int64
	if rawDom := strings.TrimSpace(r.PostFormValue("domain_id")); rawDom != "" {
		parsedDom, dErr := strconv.ParseInt(rawDom, 10, 64)
		if dErr != nil || parsedDom < 0 {
			return directory.DAGPolicy{}, "servers.dagPolicyInvalid"
		}
		domID = parsedDom
	}
	pol := directory.DAGPolicy{
		Name:                 strings.TrimSpace(r.PostFormValue("name")),
		ScopeType:            strings.ToLower(strings.TrimSpace(r.PostFormValue("scope_type"))),
		DomainID:             domID,
		Enabled:              r.PostFormValue("enabled") != "",
		TargetNodes:          nodes,
		CopyCount:            copies,
		SyncIntervalSeconds:  interval,
		IncludePrimary:       r.PostFormValue("include_primary") != "",
		IncludeArchive:       r.PostFormValue("include_archive") != "",
		IncludePublicFolders: r.PostFormValue("include_public_folders") != "",
	}
	if err := directory.ValidateDAGPolicy(pol); err != nil {
		return directory.DAGPolicy{}, "servers.dagPolicyInvalid"
	}
	return pol, ""
}

func parseNodeListCSV(raw string) ([]int, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, true
	}
	parts := strings.Split(trimmed, ",")
	out := make([]int, 0, len(parts))
	for i := range parts {
		item := strings.TrimSpace(parts[i])
		if item == "" {
			continue
		}
		nid, err := strconv.Atoi(item)
		if err != nil || nid < 0 || nid > 255 {
			return nil, false
		}
		out = append(out, nid)
	}
	return out, true
}

func (s *Server) handleUIDeleteDAGPolicy(w http.ResponseWriter, r *http.Request) {
	if cl, ok := s.uiAuthorized(w, r); !ok || cl.Login == "" {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.render(w, r, "servers-panel", s.serversPageData(r, "servers.dagPolicyInvalid", ""))
		return
	}
	if deleted, dErr := s.dir.DeleteDAGPolicy(id); dErr != nil || !deleted {
		s.render(w, r, "servers-panel", s.serversPageData(r, s.notice("servers.dagPolicyDeleteFailed", dErr), ""))
		return
	}
	s.reconcileDAGBestEffort(r.Context())
	s.auditDAG(r, "dag.policy.delete", strconv.FormatInt(id, 10), nil)
	s.render(w, r, "servers-panel", s.serversPageData(r, "", "servers.dagPolicyDeleted"))
}

func (s *Server) handleUISyncDAGCopy(w http.ResponseWriter, r *http.Request) {
	if cl, ok := s.uiAuthorized(w, r); !ok || cl.Login == "" {
		return
	}
	key, nid, errKey := parseUIDAGActionForm(r)
	if errKey != "" {
		s.render(w, r, "servers-panel", s.serversPageData(r, errKey, ""))
		return
	}
	if s.replEngine == nil {
		s.render(w, r, "servers-panel", s.serversPageData(r, "servers.dagEngineUnavailable", ""))
		return
	}
	cn, bytesN, err := s.replEngine.SyncStoreCopies(r.Context(), key, nid, false)
	if err != nil {
		s.render(w, r, "servers-panel", s.serversPageData(r, s.notice("servers.dagActionFailed", err), ""))
		return
	}
	s.auditDAG(r, "dag.copy.sync", key, map[string]any{"target_node": nid, "cn": cn, "bytes": bytesN})
	s.render(w, r, "servers-panel", s.serversPageData(r, "", "servers.dagSynced"))
}

func (s *Server) handleUISwitchoverDAGCopy(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	key, nid, errKey := parseUIDAGActionForm(r)
	if errKey != "" || nid < 0 {
		s.render(w, r, "servers-panel", s.serversPageData(r, "servers.dagActionInvalid", ""))
		return
	}
	if s.replEngine == nil {
		s.render(w, r, "servers-panel", s.serversPageData(r, "servers.dagEngineUnavailable", ""))
		return
	}
	ev, err := s.replEngine.Switchover(r.Context(), key, nid, cl.Login)
	if err != nil {
		s.render(w, r, "servers-panel", s.serversPageData(r, s.notice("servers.dagActionFailed", err), ""))
		return
	}
	s.auditDAG(r, "dag.switchover", key, ev)
	s.render(w, r, "servers-panel", s.serversPageData(r, "", "servers.dagSwitchedOver"))
}

func (s *Server) handleUIFailoverDAGCopy(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	key, nid, errKey := parseUIDAGActionForm(r)
	if errKey != "" || nid < 0 {
		s.render(w, r, "servers-panel", s.serversPageData(r, "servers.dagActionInvalid", ""))
		return
	}
	if s.replEngine == nil {
		s.render(w, r, "servers-panel", s.serversPageData(r, "servers.dagEngineUnavailable", ""))
		return
	}
	force := r.PostFormValue("force") != ""
	ev, err := s.replEngine.Failover(r.Context(), key, nid, force, "admin ui failover", cl.Login)
	if err != nil {
		s.render(w, r, "servers-panel", s.serversPageData(r, s.notice("servers.dagActionFailed", err), ""))
		return
	}
	s.auditDAG(r, "dag.failover", key, ev)
	s.render(w, r, "servers-panel", s.serversPageData(r, "", "servers.dagFailedOver"))
}

func (s *Server) handleUIReseedDAGCopy(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	key, nid, errKey := parseUIDAGActionForm(r)
	if errKey != "" || nid < 0 {
		s.render(w, r, "servers-panel", s.serversPageData(r, "servers.dagActionInvalid", ""))
		return
	}
	if s.replEngine == nil {
		s.render(w, r, "servers-panel", s.serversPageData(r, "servers.dagEngineUnavailable", ""))
		return
	}
	cn, err := s.replEngine.Reseed(r.Context(), key, nid, cl.Login)
	if err != nil {
		s.render(w, r, "servers-panel", s.serversPageData(r, s.notice("servers.dagActionFailed", err), ""))
		return
	}
	s.auditDAG(r, "dag.reseed", key, map[string]any{"target_node": nid, "cn": cn})
	s.render(w, r, "servers-panel", s.serversPageData(r, "", "servers.dagReseeded"))
}

func parseUIDAGActionForm(r *http.Request) (string, int, string) {
	key := strings.TrimSpace(r.PostFormValue("store_key"))
	if !validStoreKeyInput(key) {
		return "", 0, "servers.dagActionInvalid"
	}
	nid, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue("node_id")))
	if err != nil || nid < 0 || nid > 255 {
		return "", 0, "servers.dagActionInvalid"
	}
	return key, nid, ""
}
