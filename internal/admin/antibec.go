package admin

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"hermex/internal/antibec"
	"hermex/internal/directory"
	"hermex/internal/mta"
)

// AntiBECStore is the optional directory capability backing Anti-BEC policies,
// VIP display names, events, and live evaluation.
type AntiBECStore interface {
	mta.AntiBECDirectory
	GetAntiBECPolicy(scopeType string, scopeID int64) (directory.AntiBECPolicy, bool, error)
	SetAntiBECPolicy(in directory.AntiBECPolicy) (directory.AntiBECPolicy, error)
	DeleteAntiBECPolicy(scopeType string, scopeID int64) (bool, error)
	ListAntiBECPolicies() ([]directory.AntiBECPolicy, error)
	CreateAntiBECVIP(in directory.AntiBECVIP) (int64, error)
	GetAntiBECVIP(id int64) (directory.AntiBECVIP, bool, error)
	DeleteAntiBECVIP(id int64) (bool, error)
	ListAntiBECVIPs(scopeType string, scopeID int64) ([]directory.AntiBECVIP, error)
	ListAntiBECEvents(f directory.AntiBECEventFilter) ([]directory.AntiBECEvent, error)
}

func (s *Server) antiBECStore() (AntiBECStore, bool) {
	st, ok := s.dir.(AntiBECStore)
	return st, ok
}

func (s *Server) registerAntiBECRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/antibec/policies", s.protect(http.HandlerFunc(s.handleListAntiBECPolicies)))
	mux.Handle("GET /admin/antibec/policy", s.protect(http.HandlerFunc(s.handleGetAntiBECPolicy)))
	mux.Handle("PUT /admin/antibec/policy", s.protect(http.HandlerFunc(s.handleSetAntiBECPolicy)))
	mux.Handle("DELETE /admin/antibec/policy", s.protect(http.HandlerFunc(s.handleDeleteAntiBECPolicy)))
	mux.Handle("GET /admin/antibec/vips", s.protect(http.HandlerFunc(s.handleListAntiBECVIPs)))
	mux.Handle("POST /admin/antibec/vips", s.protect(http.HandlerFunc(s.handleCreateAntiBECVIP)))
	mux.Handle("DELETE /admin/antibec/vips/{id}", s.protect(http.HandlerFunc(s.handleDeleteAntiBECVIP)))
	mux.Handle("GET /admin/antibec/events", s.protect(http.HandlerFunc(s.handleListAntiBECEvents)))
	mux.Handle("POST /admin/antibec/test", s.protect(http.HandlerFunc(s.handleTestAntiBEC)))

	mux.HandleFunc("GET /admin/ui/antibec", s.handleUIAntiBECPage)
	mux.HandleFunc("POST /admin/ui/antibec/policy", s.handleUISaveAntiBECPolicy)
	mux.HandleFunc("POST /admin/ui/antibec/policy/delete", s.handleUIDeleteAntiBECPolicy)
	mux.HandleFunc("POST /admin/ui/antibec/vips", s.handleUICreateAntiBECVIP)
	mux.HandleFunc("POST /admin/ui/antibec/vips/{id}/delete", s.handleUIDeleteAntiBECVIP)
	mux.HandleFunc("POST /admin/ui/antibec/test", s.handleUITestAntiBEC)
}

func antiBECScopeAllowed(all bool, domIDs, orgIDs []int64, scopeType string, scopeID int64) bool {
	if all {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(scopeType)) {
	case directory.AntiBECScopeDomain:
		return scopeID > 0 && slices.Contains(domIDs, scopeID)
	case directory.AntiBECScopeOrg:
		return scopeID > 0 && slices.Contains(orgIDs, scopeID)
	default:
		return false
	}
}

func (s *Server) authorizeAntiBECScope(userID int64, scopeType string, scopeID int64, write bool) (bool, error) {
	if write {
		all, domIDs, orgIDs, allowed, err := s.callerAntiBECWriteScope(userID)
		if err != nil || !allowed {
			return false, err
		}
		return antiBECScopeAllowed(all, domIDs, orgIDs, scopeType, scopeID), nil
	}
	all, domIDs, orgIDs, allowed, err := s.callerAntiBECReadScope(userID)
	if err != nil || !allowed {
		return false, err
	}
	return antiBECScopeAllowed(all, domIDs, orgIDs, scopeType, scopeID), nil
}

func parseAntiBECScopeQuery(r *http.Request) (scopeType string, scopeID int64, ok bool) {
	scopeType = strings.ToLower(strings.TrimSpace(r.URL.Query().Get("scope_type")))
	if scopeType == "" {
		scopeType = directory.AntiBECScopeGlobal
	}
	if rawID := strings.TrimSpace(r.URL.Query().Get("scope_id")); rawID != "" {
		parsed, err := strconv.ParseInt(rawID, 10, 64)
		if err != nil {
			return "", 0, false
		}
		scopeID = parsed
	}
	return scopeType, scopeID, directory.ValidAntiBECScope(scopeType, scopeID)
}

func (s *Server) handleListAntiBECPolicies(w http.ResponseWriter, r *http.Request) {
	all, domIDs, orgIDs, allowed, err := s.callerAntiBECReadScope(claimsOf(r).UserID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	st, ok := s.antiBECStore()
	if !ok {
		http.Error(w, "anti-bec store unavailable", http.StatusNotImplemented)
		return
	}
	list, err := st.ListAntiBECPolicies()
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	out := make([]directory.AntiBECPolicy, 0, len(list))
	for i := range list {
		if antiBECScopeAllowed(all, domIDs, orgIDs, list[i].ScopeType, list[i].ScopeID) {
			out = append(out, list[i])
		}
	}
	writeJSON(w, out)
}

func (s *Server) handleGetAntiBECPolicy(w http.ResponseWriter, r *http.Request) {
	scopeType, scopeID, valid := parseAntiBECScopeQuery(r)
	if !valid {
		http.Error(w, "invalid scope_type or scope_id", http.StatusBadRequest)
		return
	}
	okScope, err := s.authorizeAntiBECScope(claimsOf(r).UserID, scopeType, scopeID, false)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !okScope {
		http.Error(w, "forbidden: scope outside caller permissions", http.StatusForbidden)
		return
	}
	st, ok := s.antiBECStore()
	if !ok {
		http.Error(w, "anti-bec store unavailable", http.StatusNotImplemented)
		return
	}
	effective := r.URL.Query().Get("effective") == "1" || r.URL.Query().Get("effective") == "true"
	pol, found, pErr := s.lookupAntiBECPolicy(st, scopeType, scopeID, effective)
	if pErr != nil {
		s.fail(w, "server error", pErr, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"policy": pol, "explicit": found})
}

func (s *Server) lookupAntiBECPolicy(st AntiBECStore, scopeType string, scopeID int64, effective bool) (directory.AntiBECPolicy, bool, error) {
	if !effective {
		p, found, err := st.GetAntiBECPolicy(scopeType, scopeID)
		if err != nil || found {
			return p, found, err
		}
		if scopeType == directory.AntiBECScopeGlobal {
			return directory.DefaultAntiBECPolicy(), false, nil
		}
		return directory.AntiBECPolicy{ScopeType: scopeType, ScopeID: scopeID}, false, nil
	}
	domID, orgID := int64(0), int64(0)
	switch scopeType {
	case directory.AntiBECScopeDomain:
		domID = scopeID
		if d, found, err := s.dir.GetDomain(domID); err == nil && found {
			orgID = d.OrgID
		}
	case directory.AntiBECScopeOrg:
		orgID = scopeID
	}
	p, err := st.EffectiveAntiBECPolicy(domID, orgID)
	return p, true, err
}

func (s *Server) handleSetAntiBECPolicy(w http.ResponseWriter, r *http.Request) {
	var in directory.AntiBECPolicy
	if !readJSON(w, r, &in) {
		return
	}
	if in.ScopeType == "" {
		in.ScopeType = directory.AntiBECScopeGlobal
	}
	if !directory.ValidAntiBECScope(in.ScopeType, in.ScopeID) {
		http.Error(w, "invalid scope_type or scope_id", http.StatusBadRequest)
		return
	}
	okScope, err := s.authorizeAntiBECScope(claimsOf(r).UserID, in.ScopeType, in.ScopeID, true)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !okScope {
		http.Error(w, "forbidden: scope outside caller permissions", http.StatusForbidden)
		return
	}
	st, ok := s.antiBECStore()
	if !ok {
		http.Error(w, "anti-bec store unavailable", http.StatusNotImplemented)
		return
	}
	saved, sErr := st.SetAntiBECPolicy(in)
	if errors.Is(sErr, directory.ErrInvalidAntiBECPolicy) {
		http.Error(w, sErr.Error(), http.StatusBadRequest)
		return
	}
	if sErr != nil {
		s.fail(w, "server error", sErr, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category:    "security",
		Action:      "antibec_policy.update",
		TargetType:  "antibec_policy",
		Target:      saved.ScopeType + ":" + strconv.FormatInt(saved.ScopeID, 10),
		DetailsJSON: encodeSanitizedDetails(map[string]any{"external_tag": saved.ExternalTagEnabled, "external_banner": saved.ExternalBannerEnabled, "bec_enabled": saved.BECEnabled, "vip_action": saved.VIPAction, "lookalike_action": saved.LookalikeAction}),
	})
	writeJSON(w, saved)
}

func (s *Server) handleDeleteAntiBECPolicy(w http.ResponseWriter, r *http.Request) {
	scopeType, scopeID, valid := parseAntiBECScopeQuery(r)
	if !valid {
		http.Error(w, "invalid scope_type or scope_id", http.StatusBadRequest)
		return
	}
	okScope, err := s.authorizeAntiBECScope(claimsOf(r).UserID, scopeType, scopeID, true)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !okScope {
		http.Error(w, "forbidden: scope outside caller permissions", http.StatusForbidden)
		return
	}
	st, ok := s.antiBECStore()
	if !ok {
		http.Error(w, "anti-bec store unavailable", http.StatusNotImplemented)
		return
	}
	deleted, dErr := st.DeleteAntiBECPolicy(scopeType, scopeID)
	if errors.Is(dErr, directory.ErrInvalidAntiBECPolicy) {
		http.Error(w, dErr.Error(), http.StatusBadRequest)
		return
	}
	if dErr != nil {
		s.fail(w, "server error", dErr, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "policy override not found", http.StatusNotFound)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category:   "security",
		Action:     "antibec_policy.delete",
		TargetType: "antibec_policy",
		Target:     scopeType + ":" + strconv.FormatInt(scopeID, 10),
	})
	writeJSON(w, map[string]any{"deleted": true})
}

func (s *Server) handleListAntiBECVIPs(w http.ResponseWriter, r *http.Request) {
	all, domIDs, orgIDs, allowed, err := s.callerAntiBECReadScope(claimsOf(r).UserID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	st, ok := s.antiBECStore()
	if !ok {
		http.Error(w, "anti-bec store unavailable", http.StatusNotImplemented)
		return
	}
	scopeType := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("scope_type")))
	scopeID, sErr := parseOptionalInt64(r.URL.Query().Get("scope_id"))
	if sErr != nil {
		http.Error(w, "invalid scope_id", http.StatusBadRequest)
		return
	}
	list, lErr := st.ListAntiBECVIPs(scopeType, scopeID)
	if lErr != nil {
		s.fail(w, "server error", lErr, http.StatusInternalServerError)
		return
	}
	out := make([]directory.AntiBECVIP, 0, len(list))
	for i := range list {
		if antiBECScopeAllowed(all, domIDs, orgIDs, list[i].ScopeType, list[i].ScopeID) {
			out = append(out, list[i])
		}
	}
	writeJSON(w, out)
}

func (s *Server) handleCreateAntiBECVIP(w http.ResponseWriter, r *http.Request) {
	var in directory.AntiBECVIP
	if !readJSON(w, r, &in) {
		return
	}
	st, ok := s.validateAndAuthorizeVIPCreate(w, r, &in)
	if !ok {
		return
	}
	s.persistAntiBECVIP(w, r, st, in)
}

func (s *Server) validateAndAuthorizeVIPCreate(w http.ResponseWriter, r *http.Request, in *directory.AntiBECVIP) (AntiBECStore, bool) {
	if in.ScopeType == "" {
		in.ScopeType = directory.AntiBECScopeGlobal
	}
	if !directory.ValidAntiBECScope(in.ScopeType, in.ScopeID) {
		http.Error(w, "invalid scope_type or scope_id", http.StatusBadRequest)
		return nil, false
	}
	okScope, err := s.authorizeAntiBECScope(claimsOf(r).UserID, in.ScopeType, in.ScopeID, true)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return nil, false
	}
	if !okScope {
		http.Error(w, "forbidden: scope outside caller permissions", http.StatusForbidden)
		return nil, false
	}
	st, ok := s.antiBECStore()
	if !ok {
		http.Error(w, "anti-bec store unavailable", http.StatusNotImplemented)
		return nil, false
	}
	in.CreatedBy = claimsOf(r).Login
	return st, true
}

func (s *Server) persistAntiBECVIP(w http.ResponseWriter, r *http.Request, st AntiBECStore, in directory.AntiBECVIP) {
	id, cErr := st.CreateAntiBECVIP(in)
	if errors.Is(cErr, directory.ErrInvalidAntiBECPolicy) {
		http.Error(w, cErr.Error(), http.StatusBadRequest)
		return
	}
	if cErr != nil {
		s.fail(w, "server error", cErr, http.StatusInternalServerError)
		return
	}
	created, found, gErr := st.GetAntiBECVIP(id)
	if gErr != nil || !found {
		writeJSON(w, map[string]any{"id": id})
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category:    "security",
		Action:      "antibec_vip.create",
		TargetType:  "antibec_vip",
		Target:      strconv.FormatInt(id, 10),
		DetailsJSON: encodeSanitizedDetails(map[string]any{"scope_type": created.ScopeType, "scope_id": created.ScopeID, "display_name": created.DisplayName}),
	})
	writeJSONStatus(w, http.StatusCreated, created)
}

func (s *Server) handleDeleteAntiBECVIP(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid VIP id", http.StatusBadRequest)
		return
	}
	st, ok := s.antiBECStore()
	if !ok {
		http.Error(w, "anti-bec store unavailable", http.StatusNotImplemented)
		return
	}
	vip, found, gErr := st.GetAntiBECVIP(id)
	if gErr != nil {
		s.fail(w, "server error", gErr, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "VIP entry not found", http.StatusNotFound)
		return
	}
	okScope, aErr := s.authorizeAntiBECScope(claimsOf(r).UserID, vip.ScopeType, vip.ScopeID, true)
	if aErr != nil {
		s.fail(w, "server error", aErr, http.StatusInternalServerError)
		return
	}
	if !okScope {
		http.Error(w, "forbidden: scope outside caller permissions", http.StatusForbidden)
		return
	}
	deleted, dErr := st.DeleteAntiBECVIP(id)
	if dErr != nil {
		s.fail(w, "server error", dErr, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category:   "security",
		Action:     "antibec_vip.delete",
		TargetType: "antibec_vip",
		Target:     strconv.FormatInt(id, 10),
	})
	writeJSON(w, map[string]any{"deleted": deleted})
}

func (s *Server) handleListAntiBECEvents(w http.ResponseWriter, r *http.Request) {
	all, domIDs, orgIDs, allowed, err := s.callerAntiBECReadScope(claimsOf(r).UserID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	st, ok := s.antiBECStore()
	if !ok {
		http.Error(w, "anti-bec store unavailable", http.StatusNotImplemented)
		return
	}
	if !all && len(domIDs) == 0 && len(orgIDs) == 0 {
		writeJSON(w, []directory.AntiBECEvent{})
		return
	}
	limit, lErr := parseOptionalInt64(r.URL.Query().Get("limit"))
	if lErr != nil {
		http.Error(w, "invalid limit", http.StatusBadRequest)
		return
	}
	offset, oErr := parseOptionalInt64(r.URL.Query().Get("offset"))
	if oErr != nil {
		http.Error(w, "invalid offset", http.StatusBadRequest)
		return
	}
	events, eErr := st.ListAntiBECEvents(directory.AntiBECEventFilter{
		AllScopes: all,
		DomainIDs: domIDs,
		MatchType: r.URL.Query().Get("match_type"),
		Action:    r.URL.Query().Get("action"),
		Limit:     int(limit),
		Offset:    int(offset),
	})
	if eErr != nil {
		s.fail(w, "server error", eErr, http.StatusInternalServerError)
		return
	}
	writeJSON(w, normalizeNilSlice(events))
}

type antiBECTestReq struct {
	DomainID      int64  `json:"domain_id"`
	EnvelopeFrom  string `json:"envelope_from"`
	FromHeader    string `json:"from_header"`
	ReplyToHeader string `json:"reply_to_header"`
	Subject       string `json:"subject"`
	RawMessage    string `json:"raw_message"`
}

func (s *Server) handleTestAntiBEC(w http.ResponseWriter, r *http.Request) {
	var req antiBECTestReq
	if !readJSON(w, r, &req) {
		return
	}
	res, pol, status, errMsg := s.simulateAntiBEC(claimsOf(r).UserID, req)
	if status != http.StatusOK {
		http.Error(w, errMsg, status)
		return
	}
	writeJSON(w, map[string]any{"result": res, "policy": pol})
}

func (s *Server) simulateAntiBEC(userID int64, req antiBECTestReq) (antibec.EvalResult, directory.AntiBECPolicy, int, string) {
	st, ok := s.antiBECStore()
	if !ok {
		return antibec.EvalResult{}, directory.AntiBECPolicy{}, http.StatusNotImplemented, "anti-bec store unavailable"
	}
	domID, orgID, status, msg := s.resolveAntiBECTestScope(userID, req.DomainID)
	if status != http.StatusOK {
		return antibec.EvalResult{}, directory.AntiBECPolicy{}, status, msg
	}
	raw := buildAntiBECTestRaw(req)
	res, pol, err := mta.EvaluateAntiBECForDomain(st, domID, orgID, req.EnvelopeFrom, raw)
	if err != nil {
		return antibec.EvalResult{}, directory.AntiBECPolicy{}, http.StatusInternalServerError, "server error"
	}
	return res, pol, http.StatusOK, ""
}

func (s *Server) resolveAntiBECTestScope(userID, reqDomID int64) (domID, orgID int64, status int, msg string) {
	all, domIDs, orgIDs, allowed, err := s.callerAntiBECReadScope(userID)
	if err != nil {
		return 0, 0, http.StatusInternalServerError, "server error"
	}
	if !allowed {
		return 0, 0, http.StatusForbidden, "forbidden: insufficient privileges"
	}
	if reqDomID <= 0 {
		if !all {
			return 0, 0, http.StatusForbidden, "forbidden: domain_id required for scoped caller"
		}
		return 0, 0, http.StatusOK, ""
	}
	if !antiBECScopeAllowed(all, domIDs, orgIDs, directory.AntiBECScopeDomain, reqDomID) {
		return 0, 0, http.StatusForbidden, "forbidden: domain outside caller permissions"
	}
	d, found, dErr := s.dir.GetDomain(reqDomID)
	if dErr != nil {
		return 0, 0, http.StatusInternalServerError, "server error"
	}
	if !found {
		return 0, 0, http.StatusNotFound, "domain not found"
	}
	return d.ID, d.OrgID, http.StatusOK, ""
}

func buildAntiBECTestRaw(req antiBECTestReq) []byte {
	if strings.TrimSpace(req.RawMessage) != "" {
		return []byte(req.RawMessage)
	}
	clean := func(v string) string {
		return strings.TrimSpace(strings.NewReplacer("\r", "", "\n", "", "\x00", "").Replace(v))
	}
	var lines []string
	if from := clean(req.FromHeader); from != "" {
		lines = append(lines, "From: "+from)
	} else if env := clean(req.EnvelopeFrom); env != "" {
		lines = append(lines, "From: "+env)
	}
	if rt := clean(req.ReplyToHeader); rt != "" {
		lines = append(lines, "Reply-To: "+rt)
	}
	if subj := clean(req.Subject); subj != "" {
		lines = append(lines, "Subject: "+subj)
	}
	lines = append(lines, "", "Simulation payload.", "")
	return []byte(strings.Join(lines, "\r\n"))
}

func parseOptionalInt64(raw string) (int64, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, nil
	}
	return strconv.ParseInt(trimmed, 10, 64)
}
