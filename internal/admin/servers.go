package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

type serverMutationReq struct {
	ID                *int    `json:"id"`
	Name              *string `json:"name"`
	Hostname          *string `json:"hostname"`
	InternalHTTPURL   *string `json:"internal_http_url"`
	InternalIMAPAddr  *string `json:"internal_imap_addr"`
	InternalPOP3Addr  *string `json:"internal_pop3_addr"`
	InternalSieveAddr *string `json:"internal_sieve_addr"`
	InternalSMTPAddr  *string `json:"internal_smtp_addr"`
	InternalLMTPAddr  *string `json:"internal_lmtp_addr"`
	Enabled           *bool   `json:"enabled"`
	IsDefault         *bool   `json:"is_default"`
	Weight            *int    `json:"weight"`
	Notes             *string `json:"notes"`
}

func (s *Server) handleListServers(w http.ResponseWriter, _ *http.Request) {
	list, err := s.dir.ListServers()
	if err != nil {
		s.fail(w, "could not list servers", err, http.StatusInternalServerError)
		return
	}
	if list == nil {
		list = []directory.Server{}
	}
	writeJSON(w, list)
}

func (s *Server) handleGetServer(w http.ResponseWriter, r *http.Request) {
	id, ok := parseServerPathID(w, r)
	if !ok {
		return
	}
	srv, found, err := s.dir.GetServer(id)
	if err != nil {
		s.fail(w, "could not read server", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no such server", http.StatusNotFound)
		return
	}
	writeJSON(w, srv)
}

func (s *Server) handleCreateServer(w http.ResponseWriter, r *http.Request) {
	var req serverMutationReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if req.ID == nil || req.Name == nil {
		http.Error(w, "id and name are required", http.StatusBadRequest)
		return
	}
	if _, exists, err := s.dir.GetServer(*req.ID); err != nil {
		s.fail(w, "could not check server", err, http.StatusInternalServerError)
		return
	} else if exists {
		http.Error(w, "server id already exists", http.StatusConflict)
		return
	}
	srv := directory.Server{ID: *req.ID, Enabled: true, Weight: 100}
	mergeServerReq(&srv, req)
	if err := s.dir.UpsertServer(srv); err != nil {
		s.fail(w, err.Error(), err, http.StatusBadRequest)
		return
	}
	s.auditServerMutation(r, "server.create", srv)
	writeJSONStatus(w, http.StatusCreated, srv)
}

func (s *Server) handleUpdateServer(w http.ResponseWriter, r *http.Request) {
	id, ok := parseServerPathID(w, r)
	if !ok {
		return
	}
	cur, found, err := s.dir.GetServer(id)
	if err != nil {
		s.fail(w, "could not load server", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no such server", http.StatusNotFound)
		return
	}
	var req serverMutationReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	mergeServerReq(&cur, req)
	if err := s.dir.UpsertServer(cur); err != nil {
		s.fail(w, err.Error(), err, http.StatusBadRequest)
		return
	}
	s.auditServerMutation(r, "server.update", cur)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleDeleteServer(w http.ResponseWriter, r *http.Request) {
	id, ok := parseServerPathID(w, r)
	if !ok {
		return
	}
	deleted, err := s.dir.DeleteServer(id)
	if errors.Is(err, directory.ErrServerInUse) {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if err != nil {
		s.fail(w, err.Error(), err, http.StatusBadRequest)
		return
	}
	if !deleted {
		http.Error(w, "no such server", http.StatusNotFound)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "system", Action: "server.delete", TargetType: "server", Target: strconv.Itoa(id),
	})
	w.WriteHeader(http.StatusNoContent)
}

func parseServerPathID(w http.ResponseWriter, r *http.Request) (int, bool) {
	id, err := strconv.Atoi(r.PathValue("serverID"))
	if err != nil || id < 0 || id > 255 {
		http.Error(w, "invalid server id", http.StatusBadRequest)
		return 0, false
	}
	return id, true
}

func mergeServerReq(dst *directory.Server, req serverMutationReq) {
	setIf(&dst.Name, req.Name)
	setIf(&dst.Hostname, req.Hostname)
	setIf(&dst.InternalHTTPURL, req.InternalHTTPURL)
	setIf(&dst.InternalIMAPAddr, req.InternalIMAPAddr)
	setIf(&dst.InternalPOP3Addr, req.InternalPOP3Addr)
	setIf(&dst.InternalSieveAddr, req.InternalSieveAddr)
	setIf(&dst.InternalSMTPAddr, req.InternalSMTPAddr)
	setIf(&dst.InternalLMTPAddr, req.InternalLMTPAddr)
	setIf(&dst.Enabled, req.Enabled)
	setIf(&dst.IsDefault, req.IsDefault)
	setIf(&dst.Weight, req.Weight)
	setIf(&dst.Notes, req.Notes)
}

func (s *Server) auditServerMutation(r *http.Request, action string, srv directory.Server) {
	s.recordAudit(r, directory.AuditEvent{
		Category: "system", Action: action, TargetType: "server", Target: strconv.Itoa(srv.ID),
		DetailsJSON: encodeSanitizedDetails(map[string]any{"name": srv.Name, "hostname": srv.Hostname, "enabled": srv.Enabled, "is_default": srv.IsDefault}),
	})
}

func (s *Server) handleUIServers(w http.ResponseWriter, r *http.Request) {
	if !s.uiRequireSystemPage(w, r) {
		return
	}
	data := s.serversPageData(r, "", "")
	data["Nav"] = "servers"
	s.render(w, r, "servers.html", data)
}

func (s *Server) handleUICreateServer(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	srv, parseErr := serverFromForm(r, nil)
	if parseErr != "" {
		s.render(w, r, "servers-panel", s.serversPageData(r, parseErr, ""))
		return
	}
	if _, exists, err := s.dir.GetServer(srv.ID); err != nil {
		s.render(w, r, "servers-panel", s.serversPageData(r, s.notice("servers.saveFailed", err), ""))
		return
	} else if exists {
		s.render(w, r, "servers-panel", s.serversPageData(r, "servers.exists", ""))
		return
	}
	if err := s.dir.UpsertServer(srv); err != nil {
		s.render(w, r, "servers-panel", s.serversPageData(r, s.notice("servers.saveFailed", err), ""))
		return
	}
	s.auditServerMutation(r, "server.create", srv)
	s.render(w, r, "servers-panel", s.serversPageData(r, "", "servers.saved"))
}

func (s *Server) handleUIUpdateServer(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	id, err := strconv.Atoi(r.PathValue("serverID"))
	if err != nil || id < 0 || id > 255 {
		s.render(w, r, "servers-panel", s.serversPageData(r, "servers.invalidID", ""))
		return
	}
	srv, parseErr := serverFromForm(r, &id)
	if parseErr != "" {
		s.render(w, r, "servers-panel", s.serversPageData(r, parseErr, ""))
		return
	}
	if err := s.dir.UpsertServer(srv); err != nil {
		s.render(w, r, "servers-panel", s.serversPageData(r, s.notice("servers.saveFailed", err), ""))
		return
	}
	s.auditServerMutation(r, "server.update", srv)
	s.render(w, r, "servers-panel", s.serversPageData(r, "", "servers.saved"))
}

func (s *Server) handleUIDeleteServer(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	var errMsg string
	id, err := strconv.Atoi(r.PathValue("serverID"))
	if err != nil || id < 0 || id > 255 {
		errMsg = "servers.invalidID"
	} else if _, dErr := s.dir.DeleteServer(id); errors.Is(dErr, directory.ErrServerInUse) {
		errMsg = "servers.inUse"
	} else if dErr != nil {
		errMsg = s.notice("servers.deleteFailed", dErr)
	} else {
		s.recordAudit(r, directory.AuditEvent{
			Category: "system", Action: "server.delete", TargetType: "server", Target: strconv.Itoa(id),
		})
	}
	s.render(w, r, "servers-panel", s.serversPageData(r, errMsg, ""))
}

type dagPolicyView struct {
	directory.DAGPolicy
	TargetNodesCSV string
	ScopeLabel     string
}

func (s *Server) serversPageData(r *http.Request, errMsg, savedMsg string) map[string]any {
	list, err := s.dir.ListServers()
	haCfg, nodeHealth, rebal, pendingUndo := s.loadClusterHAPageData()
	policies, copies, events, domains := s.loadDAGPageData()
	drainRuns, drErr := s.dir.ListPodDrainRuns(nil, 20)
	if drErr != nil {
		drainRuns = nil
	}
	return map[string]any{
		"CSRF":             csrfCookieValue(r),
		"Servers":          list,
		"ServersError":     s.listFailure("what.servers", err),
		"HASettings":       haCfg,
		"NodeHealth":       nodeHealth,
		"RebalancePlan":    rebal.Plan,
		"PendingUndoSends": pendingUndo,
		"DrainRuns":        drainRuns,
		"Domains":          domains,
		"DAGPolicies":      policies,
		"DAGCopies":        copies,
		"DAGEvents":        events,
		"Error":            errMsg,
		"SavedKey":         savedMsg,
	}
}

func (s *Server) loadClusterHAPageData() (
	directory.ClusterHASettings,
	[]clusterNodeHealthView,
	clusterRebalancePlanResp,
	int,
) {
	cfg, err := s.dir.GetClusterHASettings()
	if err != nil {
		cfg = directory.DefaultClusterHASettings()
	}
	views, pending, vErr := s.buildClusterHealthViews()
	if vErr != nil {
		views = nil
		pending = 0
	}
	rebal, rErr := s.computeCurrentRebalanceResp()
	if rErr != nil {
		rebal = clusterRebalancePlanResp{}
	}
	return cfg, views, rebal, pending
}

func (s *Server) loadDAGPageData() (
	[]dagPolicyView,
	[]directory.DAGStoreCopy,
	[]directory.DAGFailoverEvent,
	[]directory.DomainInfo,
) {
	rawPols, err := s.dir.ListDAGPolicies()
	if err != nil {
		rawPols = nil
	}
	views := make([]dagPolicyView, 0, len(rawPols))
	for i := range rawPols {
		p := rawPols[i]
		views = append(views, dagPolicyView{
			DAGPolicy:      p,
			TargetNodesCSV: formatIntCSV(p.TargetNodes),
			ScopeLabel:     formatDAGScopeLabel(p),
		})
	}
	copies, cErr := s.dir.ListDAGCopies(directory.DAGCopyFilter{})
	if cErr != nil {
		copies = nil
	}
	events, eErr := s.dir.ListDAGFailoverEvents("", 25)
	if eErr != nil {
		events = nil
	}
	domains, dErr := s.dir.ListDomains()
	if dErr != nil {
		domains = nil
	}
	return views, copies, events, domains
}

func formatIntCSV(vals []int) string {
	if len(vals) == 0 {
		return "auto"
	}
	parts := make([]string, 0, len(vals))
	for i := range vals {
		parts = append(parts, strconv.Itoa(vals[i]))
	}
	return strings.Join(parts, ",")
}

func formatDAGScopeLabel(p directory.DAGPolicy) string {
	if p.ScopeType == directory.RuleScopeDomain && p.DomainName != "" {
		return "domain: " + p.DomainName
	}
	if p.ScopeType == directory.RuleScopeDomain {
		return "domain #" + strconv.FormatInt(p.DomainID, 10)
	}
	return "global"
}

func serverFromForm(r *http.Request, fixedID *int) (directory.Server, string) {
	id := 0
	if fixedID != nil {
		id = *fixedID
	} else {
		parsedID, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue("id")))
		if err != nil || parsedID < 0 || parsedID > 255 {
			return directory.Server{}, "servers.invalidID"
		}
		id = parsedID
	}
	weight := 100
	if wStr := strings.TrimSpace(r.PostFormValue("weight")); wStr != "" {
		wVal, err := strconv.Atoi(wStr)
		if err != nil || wVal < 0 || wVal > 65535 {
			return directory.Server{}, "servers.invalidWeight"
		}
		weight = wVal
	}
	return directory.Server{
		ID:                id,
		Name:              strings.TrimSpace(r.PostFormValue("name")),
		Hostname:          strings.TrimSpace(r.PostFormValue("hostname")),
		InternalHTTPURL:   strings.TrimSpace(r.PostFormValue("internal_http_url")),
		InternalIMAPAddr:  strings.TrimSpace(r.PostFormValue("internal_imap_addr")),
		InternalPOP3Addr:  strings.TrimSpace(r.PostFormValue("internal_pop3_addr")),
		InternalSieveAddr: strings.TrimSpace(r.PostFormValue("internal_sieve_addr")),
		InternalSMTPAddr:  strings.TrimSpace(r.PostFormValue("internal_smtp_addr")),
		InternalLMTPAddr:  strings.TrimSpace(r.PostFormValue("internal_lmtp_addr")),
		Enabled:           r.PostFormValue("enabled") != "",
		IsDefault:         r.PostFormValue("is_default") != "",
		Weight:            weight,
		Notes:             strings.TrimSpace(r.PostFormValue("notes")),
	}, ""
}
