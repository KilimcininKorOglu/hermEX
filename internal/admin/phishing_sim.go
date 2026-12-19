package admin

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/phishsim"
)

// PhishingSimStore is the optional directory capability backing phishing simulations.
type PhishingSimStore interface {
	phishsim.Store
	ListPhishingSimTemplates() ([]directory.PhishingSimTemplate, error)
	CreatePhishingSimTemplate(in directory.PhishingSimTemplate) (directory.PhishingSimTemplate, error)
	UpdatePhishingSimTemplate(in directory.PhishingSimTemplate) (directory.PhishingSimTemplate, bool, error)
	DeletePhishingSimTemplate(id int64) (bool, error)
	ListPhishingSimCampaigns() ([]directory.PhishingSimCampaign, error)
	CreatePhishingSimCampaign(in directory.PhishingSimCampaign) (directory.PhishingSimCampaign, error)
	CancelPhishingSimCampaign(id, nowUnix int64) (bool, error)
	DeletePhishingSimCampaign(id int64) (bool, error)
	ListPhishingSimTargets(campaignID int64, limit int) ([]directory.PhishingSimTarget, error)
	GetPhishingSimMetrics(campaignID int64) (directory.PhishingSimMetrics, bool, error)
	ListPhishingSimEvents(campaignID int64, limit int) ([]directory.PhishingSimEvent, error)
}

// PhishingSimDeliverFunc delivers one simulated phishing message directly to a recipient mailbox.
type PhishingSimDeliverFunc = phishsim.DeliverFunc

// SetPhishingSimDeliverer wires direct mailbox delivery for phishing simulation launches.
func (s *Server) SetPhishingSimDeliverer(fn PhishingSimDeliverFunc) {
	s.phishSimDeliver = fn
}

func (s *Server) phishingSimStore() (PhishingSimStore, bool) {
	st, ok := s.dir.(PhishingSimStore)
	return st, ok
}

func (s *Server) registerPhishingSimRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/phishing-sim/templates", s.protect(http.HandlerFunc(s.handleListPhishSimTemplates)))
	mux.Handle("POST /admin/phishing-sim/templates", s.protect(http.HandlerFunc(s.handleCreatePhishSimTemplate)))
	mux.Handle("GET /admin/phishing-sim/templates/{id}", s.protect(http.HandlerFunc(s.handleGetPhishSimTemplate)))
	mux.Handle("PUT /admin/phishing-sim/templates/{id}", s.protect(http.HandlerFunc(s.handleUpdatePhishSimTemplate)))
	mux.Handle("DELETE /admin/phishing-sim/templates/{id}", s.protect(http.HandlerFunc(s.handleDeletePhishSimTemplate)))

	mux.Handle("GET /admin/phishing-sim/campaigns", s.protect(http.HandlerFunc(s.handleListPhishSimCampaigns)))
	mux.Handle("POST /admin/phishing-sim/campaigns", s.protect(http.HandlerFunc(s.handleCreatePhishSimCampaign)))
	mux.Handle("GET /admin/phishing-sim/campaigns/{id}", s.protect(http.HandlerFunc(s.handleGetPhishSimCampaign)))
	mux.Handle("POST /admin/phishing-sim/campaigns/{id}/launch", s.protect(http.HandlerFunc(s.handleLaunchPhishSimCampaign)))
	mux.Handle("POST /admin/phishing-sim/campaigns/{id}/cancel", s.protect(http.HandlerFunc(s.handleCancelPhishSimCampaign)))
	mux.Handle("DELETE /admin/phishing-sim/campaigns/{id}", s.protect(http.HandlerFunc(s.handleDeletePhishSimCampaign)))
	mux.Handle("GET /admin/phishing-sim/campaigns/{id}/metrics", s.protect(http.HandlerFunc(s.handleGetPhishSimMetrics)))
	mux.Handle("GET /admin/phishing-sim/campaigns/{id}/targets", s.protect(http.HandlerFunc(s.handleListPhishSimTargets)))
	mux.Handle("GET /admin/phishing-sim/campaigns/{id}/events", s.protect(http.HandlerFunc(s.handleListPhishSimEvents)))

	mux.HandleFunc("GET /admin/ui/phishing-sim", s.handleUIPhishSimPage)
	mux.HandleFunc("POST /admin/ui/phishing-sim/templates", s.handleUICreatePhishSimTemplate)
	mux.HandleFunc("POST /admin/ui/phishing-sim/templates/{id}/delete", s.handleUIDeletePhishSimTemplate)
	mux.HandleFunc("POST /admin/ui/phishing-sim/campaigns", s.handleUICreatePhishSimCampaign)
	mux.HandleFunc("POST /admin/ui/phishing-sim/campaigns/{id}/launch", s.handleUILaunchPhishSimCampaign)
	mux.HandleFunc("POST /admin/ui/phishing-sim/campaigns/{id}/cancel", s.handleUICancelPhishSimCampaign)
	mux.HandleFunc("POST /admin/ui/phishing-sim/campaigns/{id}/delete", s.handleUIDeletePhishSimCampaign)
}

func (s *Server) phishSimDeps(st PhishingSimStore) phishsim.Deps {
	return phishsim.Deps{
		Store:       st,
		Deliver:     s.phishSimDeliver,
		DefaultHost: s.paths.ServerHostname(),
		Now:         time.Now,
	}
}

func phishSimScopeAllowed(sc ruleAccessScopes, scopeType string, scopeID int64, write bool) bool {
	if scopeType == directory.PhishingSimScopeGlobal {
		if write {
			return sc.allWrite
		}
		return sc.hasAnyRead()
	}
	if write {
		if sc.allWrite {
			return true
		}
		return phishSimScopedIDAllowed(scopeType, scopeID, sc.orgWriteIDs, sc.domWriteIDs)
	}
	if sc.allRead {
		return true
	}
	return phishSimScopedIDAllowed(scopeType, scopeID, sc.orgReadIDs, sc.domReadIDs)
}

func phishSimScopedIDAllowed(scopeType string, scopeID int64, orgIDs, domIDs []int64) bool {
	switch scopeType {
	case directory.PhishingSimScopeOrg:
		return scopeID > 0 && slices.Contains(orgIDs, scopeID)
	case directory.PhishingSimScopeDomain:
		return scopeID > 0 && slices.Contains(domIDs, scopeID)
	default:
		return false
	}
}

func (s *Server) authorizePhishSim(userID int64, scopeType string, scopeID int64, write bool) (bool, error) {
	sc, err := s.callerComplianceScopes(userID, false)
	if err != nil {
		return false, err
	}
	return phishSimScopeAllowed(sc, scopeType, scopeID, write), nil
}

func (s *Server) handleListPhishSimTemplates(w http.ResponseWriter, r *http.Request) {
	st, sc, ok := s.loadPhishSimReadContext(w, r)
	if !ok {
		return
	}
	all, err := st.ListPhishingSimTemplates()
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, filterPhishSimTemplates(sc, all))
}

func (s *Server) loadPhishSimReadContext(w http.ResponseWriter, r *http.Request) (PhishingSimStore, ruleAccessScopes, bool) {
	sc, err := s.callerComplianceScopes(claimsOf(r).UserID, false)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return nil, ruleAccessScopes{}, false
	}
	if !sc.hasAnyRead() {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return nil, ruleAccessScopes{}, false
	}
	st, ok := s.phishingSimStore()
	if !ok {
		http.Error(w, "phishing simulation unavailable", http.StatusNotImplemented)
		return nil, ruleAccessScopes{}, false
	}
	return st, sc, true
}

func filterPhishSimTemplates(sc ruleAccessScopes, all []directory.PhishingSimTemplate) []directory.PhishingSimTemplate {
	out := make([]directory.PhishingSimTemplate, 0, len(all))
	for i := range all {
		if phishSimScopeAllowed(sc, all[i].ScopeType, all[i].ScopeID, false) {
			out = append(out, all[i])
		}
	}
	return out
}

func (s *Server) handleGetPhishSimTemplate(w http.ResponseWriter, r *http.Request) {
	id, ok := parseIDParam(w, r, "id")
	if !ok {
		return
	}
	st, supported := s.phishingSimStore()
	if !supported {
		http.Error(w, "phishing simulation unavailable", http.StatusNotImplemented)
		return
	}
	tpl, found, err := st.GetPhishingSimTemplate(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "template not found", http.StatusNotFound)
		return
	}
	allowed, aErr := s.authorizePhishSim(claimsOf(r).UserID, tpl.ScopeType, tpl.ScopeID, false)
	if aErr != nil {
		s.fail(w, "server error", aErr, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden: template outside caller scope", http.StatusForbidden)
		return
	}
	writeJSON(w, tpl)
}

func (s *Server) handleCreatePhishSimTemplate(w http.ResponseWriter, r *http.Request) {
	st, ok := s.phishingSimStore()
	if !ok {
		http.Error(w, "phishing simulation unavailable", http.StatusNotImplemented)
		return
	}
	var req directory.PhishingSimTemplate
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 262144)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	req = directory.NormalizePhishingSimTemplate(req)
	if err := directory.ValidatePhishingSimTemplate(req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	allowed, aErr := s.authorizePhishSim(claimsOf(r).UserID, req.ScopeType, req.ScopeID, true)
	if aErr != nil {
		s.fail(w, "server error", aErr, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden: scope outside caller permissions", http.StatusForbidden)
		return
	}
	req.CreatedBy = claimsOf(r).Login
	saved, err := st.CreatePhishingSimTemplate(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSONStatus(w, http.StatusCreated, saved)
}

func (s *Server) handleUpdatePhishSimTemplate(w http.ResponseWriter, r *http.Request) {
	id, ok := parseIDParam(w, r, "id")
	if !ok {
		return
	}
	st, cur, allowed := s.loadMutablePhishSimTemplate(w, r, id)
	if !allowed {
		return
	}
	var req directory.PhishingSimTemplate
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 262144)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	req.ID = cur.ID
	req = directory.NormalizePhishingSimTemplate(req)
	if err := directory.ValidatePhishingSimTemplate(req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.applyAuthorizedTemplateUpdate(w, r, st, req)
}

func (s *Server) loadMutablePhishSimTemplate(w http.ResponseWriter, r *http.Request, id int64) (PhishingSimStore, directory.PhishingSimTemplate, bool) {
	st, supported := s.phishingSimStore()
	if !supported {
		http.Error(w, "phishing simulation unavailable", http.StatusNotImplemented)
		return nil, directory.PhishingSimTemplate{}, false
	}
	cur, found, err := st.GetPhishingSimTemplate(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return nil, directory.PhishingSimTemplate{}, false
	}
	if !found {
		http.Error(w, "template not found", http.StatusNotFound)
		return nil, directory.PhishingSimTemplate{}, false
	}
	if cur.IsBuiltin {
		http.Error(w, directory.ErrPhishingSimBuiltinImmutable, http.StatusConflict)
		return nil, directory.PhishingSimTemplate{}, false
	}
	allowed, aErr := s.authorizePhishSim(claimsOf(r).UserID, cur.ScopeType, cur.ScopeID, true)
	if aErr != nil {
		s.fail(w, "server error", aErr, http.StatusInternalServerError)
		return nil, directory.PhishingSimTemplate{}, false
	}
	if !allowed {
		http.Error(w, "forbidden: template outside caller permissions", http.StatusForbidden)
		return nil, directory.PhishingSimTemplate{}, false
	}
	return st, cur, true
}

func (s *Server) applyAuthorizedTemplateUpdate(w http.ResponseWriter, r *http.Request, st PhishingSimStore, req directory.PhishingSimTemplate) {
	newAllowed, aErr := s.authorizePhishSim(claimsOf(r).UserID, req.ScopeType, req.ScopeID, true)
	if aErr != nil {
		s.fail(w, "server error", aErr, http.StatusInternalServerError)
		return
	}
	if !newAllowed {
		http.Error(w, "forbidden: target scope outside caller permissions", http.StatusForbidden)
		return
	}
	updated, exists, uErr := st.UpdatePhishingSimTemplate(req)
	if uErr != nil {
		http.Error(w, uErr.Error(), http.StatusBadRequest)
		return
	}
	if !exists {
		http.Error(w, "template not found", http.StatusNotFound)
		return
	}
	writeJSON(w, updated)
}

func (s *Server) handleDeletePhishSimTemplate(w http.ResponseWriter, r *http.Request) {
	id, ok := parseIDParam(w, r, "id")
	if !ok {
		return
	}
	st, _, allowed := s.loadMutablePhishSimTemplate(w, r, id)
	if !allowed {
		return
	}
	deleted, err := st.DeletePhishingSimTemplate(id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if !deleted {
		http.Error(w, "template not found", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListPhishSimCampaigns(w http.ResponseWriter, r *http.Request) {
	st, sc, ok := s.loadPhishSimReadContext(w, r)
	if !ok {
		return
	}
	all, err := st.ListPhishingSimCampaigns()
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, filterPhishSimCampaigns(sc, all))
}

func filterPhishSimCampaigns(sc ruleAccessScopes, all []directory.PhishingSimCampaign) []directory.PhishingSimCampaign {
	out := make([]directory.PhishingSimCampaign, 0, len(all))
	for i := range all {
		if phishSimScopeAllowed(sc, all[i].ScopeType, all[i].ScopeID, false) {
			out = append(out, all[i])
		}
	}
	return out
}

func (s *Server) loadAuthorizedCampaign(w http.ResponseWriter, r *http.Request, write bool) (PhishingSimStore, directory.PhishingSimCampaign, bool) {
	id, ok := parseIDParam(w, r, "id")
	if !ok {
		return nil, directory.PhishingSimCampaign{}, false
	}
	st, supported := s.phishingSimStore()
	if !supported {
		http.Error(w, "phishing simulation unavailable", http.StatusNotImplemented)
		return nil, directory.PhishingSimCampaign{}, false
	}
	camp, found, err := st.GetPhishingSimCampaign(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return nil, directory.PhishingSimCampaign{}, false
	}
	if !found {
		http.Error(w, "campaign not found", http.StatusNotFound)
		return nil, directory.PhishingSimCampaign{}, false
	}
	allowed, aErr := s.authorizePhishSim(claimsOf(r).UserID, camp.ScopeType, camp.ScopeID, write)
	if aErr != nil {
		s.fail(w, "server error", aErr, http.StatusInternalServerError)
		return nil, directory.PhishingSimCampaign{}, false
	}
	if !allowed {
		http.Error(w, "forbidden: campaign outside caller scope", http.StatusForbidden)
		return nil, directory.PhishingSimCampaign{}, false
	}
	return st, camp, true
}

func (s *Server) handleGetPhishSimCampaign(w http.ResponseWriter, r *http.Request) {
	if _, camp, ok := s.loadAuthorizedCampaign(w, r, false); ok {
		writeJSON(w, camp)
	}
}

func (s *Server) handleCreatePhishSimCampaign(w http.ResponseWriter, r *http.Request) {
	st, ok := s.phishingSimStore()
	if !ok {
		http.Error(w, "phishing simulation unavailable", http.StatusNotImplemented)
		return
	}
	var req directory.PhishingSimCampaign
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 131072)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	req = directory.NormalizePhishingSimCampaign(req)
	if err := directory.ValidatePhishingSimCampaign(req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !s.authorizeCampaignCreate(w, r, st, req) {
		return
	}
	req.CreatedBy = claimsOf(r).Login
	saved, err := st.CreatePhishingSimCampaign(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSONStatus(w, http.StatusCreated, saved)
}

func (s *Server) authorizeCampaignCreate(w http.ResponseWriter, r *http.Request, st PhishingSimStore, req directory.PhishingSimCampaign) bool {
	sc, err := s.callerComplianceScopes(claimsOf(r).UserID, false)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return false
	}
	if !phishSimScopeAllowed(sc, req.ScopeType, req.ScopeID, true) {
		http.Error(w, "forbidden: campaign scope outside caller permissions", http.StatusForbidden)
		return false
	}
	tpl, found, tErr := st.GetPhishingSimTemplate(req.TemplateID)
	if tErr != nil {
		s.fail(w, "server error", tErr, http.StatusInternalServerError)
		return false
	}
	if !found {
		http.Error(w, "template not found", http.StatusNotFound)
		return false
	}
	if !phishSimScopeAllowed(sc, tpl.ScopeType, tpl.ScopeID, false) {
		http.Error(w, "forbidden: template outside caller scope", http.StatusForbidden)
		return false
	}
	return true
}

func (s *Server) handleLaunchPhishSimCampaign(w http.ResponseWriter, r *http.Request) {
	st, camp, ok := s.loadAuthorizedCampaign(w, r, true)
	if !ok {
		return
	}
	res, err := phishsim.LaunchCampaign(r.Context(), s.phishSimDeps(st), camp.ID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	writeJSON(w, res)
}

func (s *Server) handleCancelPhishSimCampaign(w http.ResponseWriter, r *http.Request) {
	st, camp, ok := s.loadAuthorizedCampaign(w, r, true)
	if !ok {
		return
	}
	cancelled, err := st.CancelPhishingSimCampaign(camp.ID, time.Now().UTC().Unix())
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !cancelled {
		http.Error(w, "campaign cannot be cancelled in its current status", http.StatusConflict)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "id": camp.ID, "status": directory.PhishingSimStatusCancelled})
}

func (s *Server) handleDeletePhishSimCampaign(w http.ResponseWriter, r *http.Request) {
	st, camp, ok := s.loadAuthorizedCampaign(w, r, true)
	if !ok {
		return
	}
	deleted, err := st.DeletePhishingSimCampaign(camp.ID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "campaign not found", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleGetPhishSimMetrics(w http.ResponseWriter, r *http.Request) {
	st, camp, ok := s.loadAuthorizedCampaign(w, r, false)
	if !ok {
		return
	}
	metrics, found, err := st.GetPhishingSimMetrics(camp.ID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "campaign not found", http.StatusNotFound)
		return
	}
	writeJSON(w, metrics)
}

func (s *Server) handleListPhishSimTargets(w http.ResponseWriter, r *http.Request) {
	st, camp, ok := s.loadAuthorizedCampaign(w, r, false)
	if !ok {
		return
	}
	limit := parseSimListLimit(r, 200, 5000)
	targets, err := st.ListPhishingSimTargets(camp.ID, limit)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, targets)
}

func (s *Server) handleListPhishSimEvents(w http.ResponseWriter, r *http.Request) {
	st, camp, ok := s.loadAuthorizedCampaign(w, r, false)
	if !ok {
		return
	}
	limit := parseSimListLimit(r, 200, 1000)
	events, err := st.ListPhishingSimEvents(camp.ID, limit)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, events)
}

func parseSimListLimit(r *http.Request, def, max int) int {
	raw := strings.TrimSpace(r.URL.Query().Get("limit"))
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > max {
		return def
	}
	return n
}

func (s *Server) handleUIPhishSimPage(w http.ResponseWriter, r *http.Request) {
	cl, sc, ok := s.uiComplianceRulePage(w, r, false)
	if !ok {
		return
	}
	s.render(w, r, "phishing_sim.html", s.phishSimUIData(r, cl, sc, ""))
}

func (s *Server) uiPhishSimFormAction(w http.ResponseWriter, r *http.Request) (claims, ruleAccessScopes, PhishingSimStore, bool) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return claims{}, ruleAccessScopes{}, nil, false
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return claims{}, ruleAccessScopes{}, nil, false
	}
	if !validFormCSRF(r) {
		http.Error(w, "invalid csrf token", http.StatusForbidden)
		return claims{}, ruleAccessScopes{}, nil, false
	}
	sc, err := s.callerComplianceScopes(cl.UserID, false)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return claims{}, ruleAccessScopes{}, nil, false
	}
	st, supported := s.phishingSimStore()
	if !supported {
		s.render(w, r, "phishing_sim.html", s.phishSimUIData(r, cl, sc, "phishsim.unsupported"))
		return claims{}, ruleAccessScopes{}, nil, false
	}
	return cl, sc, st, true
}

func (s *Server) handleUICreatePhishSimTemplate(w http.ResponseWriter, r *http.Request) {
	cl, sc, st, ok := s.uiPhishSimFormAction(w, r)
	if !ok {
		return
	}
	tpl, errKey := parsePhishSimTemplateForm(r)
	if errKey != "" {
		s.render(w, r, "phishing_sim.html", s.phishSimUIData(r, cl, sc, errKey))
		return
	}
	if !phishSimScopeAllowed(sc, tpl.ScopeType, tpl.ScopeID, true) {
		http.Error(w, "forbidden: scope outside caller permissions", http.StatusForbidden)
		return
	}
	tpl.CreatedBy = cl.Login
	if _, err := st.CreatePhishingSimTemplate(tpl); err != nil {
		s.render(w, r, "phishing_sim.html", s.phishSimUIData(r, cl, sc, "phishsim.saveFailed"))
		return
	}
	http.Redirect(w, r, "/admin/ui/phishing-sim", http.StatusSeeOther)
}

func (s *Server) handleUIDeletePhishSimTemplate(w http.ResponseWriter, r *http.Request) {
	cl, sc, st, ok := s.uiPhishSimFormAction(w, r)
	if !ok {
		return
	}
	id, valid := parseIDParam(w, r, "id")
	if !valid {
		return
	}
	tpl, found, err := st.GetPhishingSimTemplate(id)
	if err != nil || !found || tpl.IsBuiltin {
		http.Redirect(w, r, "/admin/ui/phishing-sim", http.StatusSeeOther)
		return
	}
	if !phishSimScopeAllowed(sc, tpl.ScopeType, tpl.ScopeID, true) {
		http.Error(w, "forbidden: template outside caller permissions", http.StatusForbidden)
		return
	}
	if _, dErr := st.DeletePhishingSimTemplate(id); dErr != nil {
		s.render(w, r, "phishing_sim.html", s.phishSimUIData(r, cl, sc, "phishsim.deleteFailed"))
		return
	}
	http.Redirect(w, r, "/admin/ui/phishing-sim", http.StatusSeeOther)
}

func (s *Server) handleUICreatePhishSimCampaign(w http.ResponseWriter, r *http.Request) {
	cl, sc, st, ok := s.uiPhishSimFormAction(w, r)
	if !ok {
		return
	}
	camp, errKey := parsePhishSimCampaignForm(r)
	if errKey != "" {
		s.render(w, r, "phishing_sim.html", s.phishSimUIData(r, cl, sc, errKey))
		return
	}
	if !phishSimScopeAllowed(sc, camp.ScopeType, camp.ScopeID, true) {
		http.Error(w, "forbidden: scope outside caller permissions", http.StatusForbidden)
		return
	}
	tpl, found, tErr := st.GetPhishingSimTemplate(camp.TemplateID)
	if tErr != nil || !found || !phishSimScopeAllowed(sc, tpl.ScopeType, tpl.ScopeID, false) {
		http.Error(w, "forbidden: template outside caller scope", http.StatusForbidden)
		return
	}
	camp.CreatedBy = cl.Login
	if _, err := st.CreatePhishingSimCampaign(camp); err != nil {
		s.render(w, r, "phishing_sim.html", s.phishSimUIData(r, cl, sc, "phishsim.saveFailed"))
		return
	}
	http.Redirect(w, r, "/admin/ui/phishing-sim", http.StatusSeeOther)
}

func (s *Server) handleUILaunchPhishSimCampaign(w http.ResponseWriter, r *http.Request) {
	cl, sc, st, ok := s.uiPhishSimFormAction(w, r)
	if !ok {
		return
	}
	camp, valid := s.loadUICampaignForWrite(w, r, sc, st)
	if !valid {
		return
	}
	if _, err := phishsim.LaunchCampaign(r.Context(), s.phishSimDeps(st), camp.ID); err != nil {
		s.render(w, r, "phishing_sim.html", s.phishSimUIData(r, cl, sc, "phishsim.launchFailed"))
		return
	}
	http.Redirect(w, r, "/admin/ui/phishing-sim", http.StatusSeeOther)
}

func (s *Server) handleUICancelPhishSimCampaign(w http.ResponseWriter, r *http.Request) {
	_, sc, st, ok := s.uiPhishSimFormAction(w, r)
	if !ok {
		return
	}
	camp, valid := s.loadUICampaignForWrite(w, r, sc, st)
	if !valid {
		return
	}
	if _, err := st.CancelPhishingSimCampaign(camp.ID, time.Now().UTC().Unix()); err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/admin/ui/phishing-sim", http.StatusSeeOther)
}

func (s *Server) handleUIDeletePhishSimCampaign(w http.ResponseWriter, r *http.Request) {
	_, sc, st, ok := s.uiPhishSimFormAction(w, r)
	if !ok {
		return
	}
	camp, valid := s.loadUICampaignForWrite(w, r, sc, st)
	if !valid {
		return
	}
	if _, err := st.DeletePhishingSimCampaign(camp.ID); err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/admin/ui/phishing-sim", http.StatusSeeOther)
}

func (s *Server) loadUICampaignForWrite(w http.ResponseWriter, r *http.Request, sc ruleAccessScopes, st PhishingSimStore) (directory.PhishingSimCampaign, bool) {
	id, valid := parseIDParam(w, r, "id")
	if !valid {
		return directory.PhishingSimCampaign{}, false
	}
	camp, found, err := st.GetPhishingSimCampaign(id)
	if err != nil || !found {
		http.Redirect(w, r, "/admin/ui/phishing-sim", http.StatusSeeOther)
		return directory.PhishingSimCampaign{}, false
	}
	if !phishSimScopeAllowed(sc, camp.ScopeType, camp.ScopeID, true) {
		http.Error(w, "forbidden: campaign outside caller permissions", http.StatusForbidden)
		return directory.PhishingSimCampaign{}, false
	}
	return camp, true
}

func (s *Server) phishSimUIData(r *http.Request, cl claims, sc ruleAccessScopes, errKey string) map[string]any {
	data := map[string]any{
		"Nav": "phishingSim", "CSRF": csrfCookieValue(r),
		"ErrKey": errKey, "CanWrite": sc.hasAnyWrite(),
		"IsSystem": sc.allRead, "User": cl.Login,
	}
	st, ok := s.phishingSimStore()
	if !ok {
		return data
	}
	if tpls, err := st.ListPhishingSimTemplates(); err == nil {
		data["Templates"] = filterPhishSimTemplates(sc, tpls)
	}
	if camps, err := st.ListPhishingSimCampaigns(); err == nil {
		visible := filterPhishSimCampaigns(sc, camps)
		data["Campaigns"] = visible
		data["Metrics"] = loadCampaignMetricsMap(st, visible)
	}
	return data
}

func loadCampaignMetricsMap(st PhishingSimStore, camps []directory.PhishingSimCampaign) map[int64]directory.PhishingSimMetrics {
	out := make(map[int64]directory.PhishingSimMetrics, len(camps))
	for i := range camps {
		m, found, err := st.GetPhishingSimMetrics(camps[i].ID)
		if err == nil && found {
			out[camps[i].ID] = m
		}
	}
	return out
}

func parsePhishSimTemplateForm(r *http.Request) (directory.PhishingSimTemplate, string) {
	scopeID, err := parseOptionalInt64(r.PostFormValue("scope_id"))
	if err != nil {
		return directory.PhishingSimTemplate{}, "phishsim.invalidInput"
	}
	flags := splitLines(r.PostFormValue("red_flags"))
	tpl := directory.NormalizePhishingSimTemplate(directory.PhishingSimTemplate{
		Name: r.PostFormValue("name"), Mode: r.PostFormValue("mode"), Lang: r.PostFormValue("lang"),
		SenderName: r.PostFormValue("sender_name"), SenderEmail: r.PostFormValue("sender_email"),
		Subject: r.PostFormValue("subject"), HTMLBody: r.PostFormValue("html_body"), TextBody: r.PostFormValue("text_body"),
		TrainingTitle: r.PostFormValue("training_title"), TrainingBody: r.PostFormValue("training_body"),
		RedFlags: flags, ScopeType: r.PostFormValue("scope_type"), ScopeID: scopeID,
	})
	if vErr := directory.ValidatePhishingSimTemplate(tpl); vErr != nil {
		return directory.PhishingSimTemplate{}, "phishsim.invalidInput"
	}
	return tpl, ""
}

func parsePhishSimCampaignForm(r *http.Request) (directory.PhishingSimCampaign, string) {
	tplID, err1 := parseOptionalInt64(r.PostFormValue("template_id"))
	scopeID, err2 := parseOptionalInt64(r.PostFormValue("scope_id"))
	if err1 != nil || err2 != nil {
		return directory.PhishingSimCampaign{}, "phishsim.invalidInput"
	}
	camp := directory.NormalizePhishingSimCampaign(directory.PhishingSimCampaign{
		Name: r.PostFormValue("name"), TemplateID: tplID,
		ScopeType: r.PostFormValue("scope_type"), ScopeID: scopeID,
		TargetType: r.PostFormValue("target_type"), TargetValue: r.PostFormValue("target_value"),
		TargetUsers: splitMailFlowAddrs(r.PostFormValue("target_users")),
		BaseURL:     r.PostFormValue("base_url"), Lang: r.PostFormValue("lang"),
	})
	if vErr := directory.ValidatePhishingSimCampaign(camp); vErr != nil {
		return directory.PhishingSimCampaign{}, "phishsim.invalidInput"
	}
	return camp, ""
}

func splitLines(raw string) []string {
	parts := strings.Split(raw, "\n")
	out := make([]string, 0, len(parts))
	for i := range parts {
		if trimmed := strings.TrimSpace(parts[i]); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
