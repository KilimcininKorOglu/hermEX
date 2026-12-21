package admin

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/oab"
)

type oabStatusResponse struct {
	Settings directory.OABSettings      `json:"settings"`
	Tenants  []directory.OABTenantState `json:"tenants"`
}

type oabRebuildRequest struct {
	ScopeType string `json:"scope_type,omitempty"`
	ScopeID   int64  `json:"scope_id,omitempty"`
	Force     bool   `json:"force,omitempty"`
}

func defaultOABSettings() directory.OABSettings {
	return directory.OABSettings{
		Enabled:        true,
		RefreshMinutes: directory.DefaultOABRefreshMinutes,
		DiffRetention:  directory.DefaultOABDiffRetention,
	}
}

func (s *Server) effectiveOABSettings() (directory.OABSettings, error) {
	st, found, err := s.dir.GetOABSettings()
	if err != nil {
		return directory.OABSettings{}, err
	}
	if !found {
		return defaultOABSettings(), nil
	}
	return st, nil
}

func (s *Server) enrichOABURLs(tenants []directory.OABTenantState) []directory.OABTenantState {
	host := strings.TrimSpace(s.paths.ServerHostname())
	out := make([]directory.OABTenantState, len(tenants))
	for i := range tenants {
		out[i] = tenants[i]
		if host != "" && out[i].OABGUID != "" {
			out[i].OABURL = "https://" + host + "/oab/" + out[i].OABGUID + "/"
		}
	}
	return out
}

func (s *Server) handleGetOABSettings(w http.ResponseWriter, _ *http.Request) {
	st, err := s.effectiveOABSettings()
	if err != nil {
		s.fail(w, "could not load oab settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, st)
}

func (s *Server) handleSetOABSettings(w http.ResponseWriter, r *http.Request) {
	var in directory.OABSettings
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if err := s.dir.SetOABSettings(in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "oab_settings_updated", logging.Fields{
		"enabled": in.Enabled, "refresh_minutes": in.RefreshMinutes, "diff_retention": in.DiffRetention,
	})
	st, err := s.effectiveOABSettings()
	if err != nil {
		s.fail(w, "could not reload oab settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, st)
}

func (s *Server) handleGetOABStatus(w http.ResponseWriter, r *http.Request) {
	sc, err := s.callerRuleScopes(claimsOf(r).UserID)
	if err != nil {
		s.fail(w, "could not resolve oab scopes", err, http.StatusInternalServerError)
		return
	}
	if !sc.hasAnyRead() {
		http.Error(w, "forbidden: requires administrator scope", http.StatusForbidden)
		return
	}
	scopeType := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("scope_type")))
	scopeID, ok := parseOptionalScopeID(w, r.URL.Query().Get("scope_id"))
	if !ok {
		return
	}
	resp, err := s.buildOABStatusResponse(sc, scopeType, scopeID)
	if err != nil {
		s.fail(w, "could not list oab status", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, resp)
}

func parseOptionalScopeID(w http.ResponseWriter, raw string) (int64, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, true
	}
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid scope_id", http.StatusBadRequest)
		return 0, false
	}
	return id, true
}

func (s *Server) buildOABStatusResponse(sc ruleAccessScopes, scopeType string, scopeID int64) (oabStatusResponse, error) {
	settings, err := s.effectiveOABSettings()
	if err != nil {
		return oabStatusResponse{}, err
	}
	tenants, err := s.dir.ListOABTenants()
	if err != nil {
		return oabStatusResponse{}, err
	}
	filtered := s.filterOABTenants(tenants, sc, scopeType, scopeID)
	return oabStatusResponse{
		Settings: settings,
		Tenants:  s.enrichOABURLs(filtered),
	}, nil
}

func (s *Server) filterOABTenants(tenants []directory.OABTenantState, sc ruleAccessScopes, scopeType string, scopeID int64) []directory.OABTenantState {
	out := make([]directory.OABTenantState, 0, len(tenants))
	for i := range tenants {
		t := tenants[i]
		if !s.canReadOABTenant(t, sc) {
			continue
		}
		if scopeType != "" && t.ScopeType != scopeType {
			continue
		}
		if scopeID > 0 && t.ScopeID != scopeID {
			continue
		}
		out = append(out, t)
	}
	return out
}

func (s *Server) canReadOABTenant(t directory.OABTenantState, sc ruleAccessScopes) bool {
	if t.ScopeType != directory.RuleScopeABP {
		return sc.canReadScope(t.ScopeType, t.ScopeID)
	}
	st, ok := s.abpHABStore()
	if !ok {
		return false
	}
	pol, found, err := st.GetAddressBookPolicy(t.ScopeID)
	if err != nil || !found {
		return false
	}
	return sc.canReadScope(pol.ScopeType, pol.ScopeID)
}

func (s *Server) handleRebuildOAB(w http.ResponseWriter, r *http.Request) {
	var in oabRebuildRequest
	if r.Body != nil && r.ContentLength != 0 {
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
	}
	scopeType := strings.ToLower(strings.TrimSpace(in.ScopeType))
	if scopeType != "" && in.ScopeID <= 0 {
		http.Error(w, "scope_id is required when scope_type is set", http.StatusBadRequest)
		return
	}
	svc := oab.New(s.paths.OABDir(), s.dir, s.logger)
	tenants, err := s.runOABRebuild(r, svc, scopeType, in.ScopeID, in.Force)
	if err != nil {
		s.fail(w, "oab rebuild failed", err, http.StatusInternalServerError)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "oab_rebuilt", logging.Fields{
		"scope_type": scopeType, "scope_id": in.ScopeID, "force": in.Force, "tenants": len(tenants),
	})
	settings, err := s.effectiveOABSettings()
	if err != nil {
		s.fail(w, "could not load oab settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, oabStatusResponse{
		Settings: settings,
		Tenants:  s.enrichOABURLs(tenants),
	})
}

func (s *Server) runOABRebuild(r *http.Request, svc *oab.Service, scopeType string, scopeID int64, force bool) ([]directory.OABTenantState, error) {
	if scopeType == "" {
		return svc.RebuildAll(r.Context(), force)
	}
	st, err := svc.RebuildTenant(r.Context(), scopeType, scopeID, force)
	if err != nil {
		return nil, err
	}
	return []directory.OABTenantState{st}, nil
}

func (s *Server) handleUIOABPage(w http.ResponseWriter, r *http.Request) {
	cl, sc, ok := s.uiScopedRulePage(w, r)
	if !ok {
		return
	}
	s.render(w, r, "oab.html", s.oabPageData(r, cl.UserID, sc, panelNotice{}))
}

func (s *Server) handleUIOABSettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	sc, err := s.callerRuleScopes(cl.UserID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	refresh, rErr := strconv.Atoi(strings.TrimSpace(r.FormValue("refresh_minutes")))
	diffRet, dErr := strconv.Atoi(strings.TrimSpace(r.FormValue("diff_retention")))
	if rErr != nil || dErr != nil {
		s.render(w, r, "oab-panel", s.oabPageData(r, cl.UserID, sc, errorNotice("oab.invalidSettings")))
		return
	}
	st := directory.OABSettings{
		Enabled:        r.FormValue("enabled") == "on",
		RefreshMinutes: refresh,
		DiffRetention:  diffRet,
	}
	if err := s.dir.SetOABSettings(st); err != nil {
		s.render(w, r, "oab-panel", s.oabPageData(r, cl.UserID, sc, s.failNotice("oab.saveFailed", err)))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "oab_settings_updated", logging.Fields{
		"enabled": st.Enabled, "refresh_minutes": st.RefreshMinutes, "diff_retention": st.DiffRetention,
	})
	s.render(w, r, "oab-panel", s.oabPageData(r, cl.UserID, sc, okNotice("oab.saved")))
}

func (s *Server) handleUIOABRebuild(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	sc, err := s.callerRuleScopes(cl.UserID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	force := r.FormValue("force") == "true"
	svc := oab.New(s.paths.OABDir(), s.dir, s.logger)
	tenants, err := svc.RebuildAll(r.Context(), force)
	if err != nil {
		s.render(w, r, "oab-panel", s.oabPageData(r, cl.UserID, sc, s.failNotice("oab.rebuildFailed", err)))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "oab_rebuilt", logging.Fields{"force": force, "tenants": len(tenants)})
	s.render(w, r, "oab-panel", s.oabPageData(r, cl.UserID, sc, okNotice(msg("oab.rebuilt", strconv.Itoa(len(tenants))))))
}

func (s *Server) oabPageData(r *http.Request, userID int64, sc ruleAccessScopes, notice panelNotice) map[string]any {
	data := map[string]any{
		"Nav":      "oab",
		"CSRF":     csrfCookieValue(r),
		"Notice":   notice,
		"CanWrite": s.isSystemAdmin(userID),
	}
	resp, err := s.buildOABStatusResponse(sc, "", 0)
	if err != nil {
		data["Error"] = s.notice("oab.unread", err)
		data["Settings"] = defaultOABSettings()
		return data
	}
	data["Settings"] = resp.Settings
	data["Tenants"] = resp.Tenants
	return data
}
