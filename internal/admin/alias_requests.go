package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

// AliasRequestStore is the optional directory capability backing self-service alias policies and expiry sweep.
type AliasRequestStore interface {
	GetAliasRequestSettings() (directory.AliasRequestSettings, bool, error)
	SetAliasRequestSettings(s directory.AliasRequestSettings) error
	SweepExpiredAliases(now time.Time) (int64, error)
}

func (s *Server) aliasRequestStore() (AliasRequestStore, bool) {
	st, ok := s.dir.(AliasRequestStore)
	return st, ok
}

func (s *Server) registerAliasRequestRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/alias-requests/settings", s.protect(http.HandlerFunc(s.handleGetAliasRequestSettings)))
	mux.Handle("PUT /admin/alias-requests/settings", s.protect(s.requireSystem(s.handleSetAliasRequestSettings)))
	mux.Handle("POST /admin/alias-requests/sweep", s.protect(s.requireSystem(s.handleSweepExpiredAliases)))
	mux.HandleFunc("POST /admin/ui/approvals/alias-requests", s.handleUISaveAliasRequestSettings)
}

func (s *Server) canApproveAliasCreate(userID int64, req directory.ApprovalRequest) bool {
	if req.ScopeDomainID <= 0 {
		return req.ScopeOrgID > 0 && s.hasOrgScope(userID, req.ScopeOrgID)
	}
	if domainWriteAllowed(s.adminPerms(userID), req.ScopeDomainID) {
		return true
	}
	ok, err := s.orgAdminOfDomain(userID, req.ScopeDomainID)
	return err == nil && ok
}

func (s *Server) handleGetAliasRequestSettings(w http.ResponseWriter, r *http.Request) {
	if !s.hasPanelAccess(claimsOf(r).UserID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	st, ok := s.aliasRequestStore()
	if !ok {
		http.Error(w, "alias requests unsupported", http.StatusNotImplemented)
		return
	}
	cfg, _, err := st.GetAliasRequestSettings()
	if err != nil {
		s.fail(w, "could not read alias request settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, cfg)
}

type aliasRequestSettingsPatch struct {
	Enabled           *bool `json:"enabled"`
	AllowTemporary    *bool `json:"allow_temporary"`
	MaxPendingPerUser *int  `json:"max_pending_per_user"`
	MaxTemporaryDays  *int  `json:"max_temporary_days"`
	RequestTTLHours   *int  `json:"request_ttl_hours"`
}

func mergeAliasRequestSettings(cur directory.AliasRequestSettings, p aliasRequestSettingsPatch) directory.AliasRequestSettings {
	if p.Enabled != nil {
		cur.Enabled = *p.Enabled
	}
	if p.AllowTemporary != nil {
		cur.AllowTemporary = *p.AllowTemporary
	}
	if p.MaxPendingPerUser != nil {
		cur.MaxPendingPerUser = *p.MaxPendingPerUser
	}
	if p.MaxTemporaryDays != nil {
		cur.MaxTemporaryDays = *p.MaxTemporaryDays
	}
	if p.RequestTTLHours != nil {
		cur.RequestTTLHours = *p.RequestTTLHours
	}
	return cur
}

func (s *Server) handleSetAliasRequestSettings(w http.ResponseWriter, r *http.Request) {
	st, ok := s.aliasRequestStore()
	if !ok {
		http.Error(w, "alias requests unsupported", http.StatusNotImplemented)
		return
	}
	var patch aliasRequestSettingsPatch
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&patch); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	cur, _, err := st.GetAliasRequestSettings()
	if err != nil {
		s.fail(w, "could not read alias request settings", err, http.StatusInternalServerError)
		return
	}
	cur = mergeAliasRequestSettings(cur, patch)
	if err := st.SetAliasRequestSettings(cur); err != nil {
		if errors.Is(err, directory.ErrInvalidAliasRequestSettings) {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.fail(w, "could not save alias request settings", err, http.StatusInternalServerError)
		return
	}
	updated, _, gErr := st.GetAliasRequestSettings()
	if gErr != nil {
		s.fail(w, "could not reload alias request settings", gErr, http.StatusInternalServerError)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "alias_request_settings.update", logging.Fields{
		"enabled": updated.Enabled, "allow_temporary": updated.AllowTemporary,
		"max_pending_per_user": updated.MaxPendingPerUser, "max_temporary_days": updated.MaxTemporaryDays,
		"request_ttl_hours": updated.RequestTTLHours,
	})
	writeJSON(w, updated)
}

func (s *Server) handleSweepExpiredAliases(w http.ResponseWriter, r *http.Request) {
	st, ok := s.aliasRequestStore()
	if !ok {
		http.Error(w, "alias requests unsupported", http.StatusNotImplemented)
		return
	}
	removed, err := st.SweepExpiredAliases(time.Now())
	if err != nil {
		s.fail(w, "could not sweep expired aliases", err, http.StatusInternalServerError)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "alias_requests.sweep", logging.Fields{"removed": removed})
	writeJSON(w, map[string]int64{"removed": removed})
}

func (s *Server) fillAliasRequestSettingsData(data map[string]any) {
	st, ok := s.aliasRequestStore()
	if !ok {
		data["AliasReqSettings"] = directory.DefaultAliasRequestSettings()
		return
	}
	cfg, _, err := st.GetAliasRequestSettings()
	if err != nil {
		data["AliasReqSettings"] = directory.DefaultAliasRequestSettings()
		data["AliasReqError"] = "approvals.aliasReqLoadFailed"
		return
	}
	data["AliasReqSettings"] = cfg
}

func (s *Server) handleUISaveAliasRequestSettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	st, hasStore := s.aliasRequestStore()
	if !hasStore {
		s.render(w, r, "approvals-panel", s.approvalsPageData(r, cl, errorNotice("approvals.unsupported")))
		return
	}
	if err := r.ParseForm(); err != nil {
		s.render(w, r, "approvals-panel", s.approvalsPageData(r, cl, errorNotice("approvals.aliasReqSaveFailed")))
		return
	}
	cfg := directory.AliasRequestSettings{
		Enabled:           formCheck(r, "alias_req_enabled"),
		AllowTemporary:    formCheck(r, "alias_req_allow_temporary"),
		MaxPendingPerUser: formInt(r, "alias_req_max_pending"),
		MaxTemporaryDays:  formInt(r, "alias_req_max_days"),
		RequestTTLHours:   formInt(r, "alias_req_ttl_hours"),
	}
	if err := st.SetAliasRequestSettings(cfg); err != nil {
		s.render(w, r, "approvals-panel", s.approvalsPageData(r, cl, s.failNotice("approvals.aliasReqSaveFailed", err)))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "alias_request_settings.update", logging.Fields{
		"enabled": cfg.Enabled, "allow_temporary": cfg.AllowTemporary,
		"max_pending_per_user": cfg.MaxPendingPerUser, "max_temporary_days": cfg.MaxTemporaryDays,
		"request_ttl_hours": cfg.RequestTTLHours,
	})
	s.render(w, r, "approvals-panel", s.approvalsPageData(r, cl, okNotice("approvals.aliasReqSaved")))
}
