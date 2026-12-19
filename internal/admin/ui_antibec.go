package admin

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"hermex/internal/antibec"
	"hermex/internal/directory"
)

func (s *Server) handleUIAntiBECPage(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return
	}
	data, allowed, err := s.buildAntiBECPageData(r, cl, "", "", nil)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	s.render(w, r, "antibec.html", data)
}

func (s *Server) buildAntiBECPageData(r *http.Request, cl claims, noticeKey, errKey string, simResult *antibec.EvalResult) (map[string]any, bool, error) {
	all, domIDs, orgIDs, allowed, err := s.callerAntiBECReadScope(cl.UserID)
	if err != nil || !allowed {
		return nil, allowed, err
	}
	st, ok := s.antiBECStore()
	if !ok {
		return map[string]any{"Nav": "antibec", "Error": "antibecUi.unsupported"}, true, nil
	}
	domains, dErr := s.selectableAntiBECDomains(all, domIDs)
	if dErr != nil {
		return nil, true, dErr
	}
	scopeType, scopeID := s.selectedAntiBECScope(r, all, domains)
	pol, explicit, pErr := s.lookupAntiBECPolicy(st, scopeType, scopeID, false)
	if pErr != nil {
		return nil, true, pErr
	}
	vips, vErr := s.visibleAntiBECVIPs(st, all, domIDs, orgIDs)
	if vErr != nil {
		return nil, true, vErr
	}
	events, eErr := st.ListAntiBECEvents(directory.AntiBECEventFilter{AllScopes: all, DomainIDs: domIDs, Limit: 50})
	if eErr != nil {
		return nil, true, eErr
	}
	wAll, wDomIDs, wOrgIDs, canWrite, wErr := s.callerAntiBECWriteScope(cl.UserID)
	if wErr != nil {
		return nil, true, wErr
	}
	canEditScope := canWrite && antiBECScopeAllowed(wAll, wDomIDs, wOrgIDs, scopeType, scopeID)
	return map[string]any{
		"Nav": "antibec", "CSRF": csrfCookieValue(r), "CanAll": all,
		"CanWrite": canWrite, "CanWriteAll": wAll, "CanEditScope": canEditScope,
		"Domains": domains, "ScopeType": scopeType, "ScopeID": scopeID,
		"Policy": pol, "Explicit": explicit, "VIPs": vips,
		"Events": events, "SimResult": simResult,
		"Notice": noticeKey, "Error": errKey,
	}, true, nil
}

func (s *Server) selectableAntiBECDomains(all bool, domIDs []int64) ([]directory.DomainInfo, error) {
	list, err := s.dir.ListDomains()
	if err != nil {
		return nil, err
	}
	if all {
		return list, nil
	}
	var out []directory.DomainInfo
	for i := range list {
		if slices.Contains(domIDs, list[i].ID) {
			out = append(out, list[i])
		}
	}
	return out, nil
}

func (s *Server) selectedAntiBECScope(r *http.Request, all bool, domains []directory.DomainInfo) (string, int64) {
	st := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("scope_type")))
	sid, err := parseOptionalInt64(r.URL.Query().Get("scope_id"))
	if err != nil {
		sid = 0
	}
	if st == directory.AntiBECScopeDomain && sid > 0 {
		return st, sid
	}
	if st == directory.AntiBECScopeOrg && sid > 0 {
		return st, sid
	}
	if all {
		return directory.AntiBECScopeGlobal, 0
	}
	if len(domains) > 0 {
		return directory.AntiBECScopeDomain, domains[0].ID
	}
	return directory.AntiBECScopeGlobal, 0
}

func (s *Server) visibleAntiBECVIPs(st AntiBECStore, all bool, domIDs, orgIDs []int64) ([]directory.AntiBECVIP, error) {
	list, err := st.ListAntiBECVIPs("", 0)
	if err != nil {
		return nil, err
	}
	out := make([]directory.AntiBECVIP, 0, len(list))
	for i := range list {
		if antiBECScopeAllowed(all, domIDs, orgIDs, list[i].ScopeType, list[i].ScopeID) {
			out = append(out, list[i])
		}
	}
	return out, nil
}

func (s *Server) uiAntiBECGuard(w http.ResponseWriter, r *http.Request) (claims, AntiBECStore, bool) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "session expired", http.StatusUnauthorized)
		return claims{}, nil, false
	}
	if !validCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return claims{}, nil, false
	}
	st, ok := s.antiBECStore()
	if !ok {
		http.Error(w, "anti-bec store unavailable", http.StatusNotImplemented)
		return claims{}, nil, false
	}
	return cl, st, true
}

func (s *Server) handleUISaveAntiBECPolicy(w http.ResponseWriter, r *http.Request) {
	cl, st, ok := s.uiAntiBECGuard(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	pol, valid := parseAntiBECPolicyForm(r)
	if !valid {
		s.renderAntiBECNotice(w, r, cl, "", "antibecUi.invalidPolicy", nil)
		return
	}
	okScope, aErr := s.authorizeAntiBECScope(cl.UserID, pol.ScopeType, pol.ScopeID, true)
	if aErr != nil || !okScope {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	saved, sErr := st.SetAntiBECPolicy(pol)
	if errors.Is(sErr, directory.ErrInvalidAntiBECPolicy) {
		s.renderAntiBECNotice(w, r, cl, "", "antibecUi.invalidPolicy", nil)
		return
	}
	if sErr != nil {
		s.fail(w, "server error", sErr, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category:   "security",
		Action:     "antibec_policy.update",
		TargetType: "antibec_policy",
		Target:     saved.ScopeType + ":" + strconv.FormatInt(saved.ScopeID, 10),
	})
	s.renderAntiBECNotice(w, r, cl, "antibecUi.policySaved", "", nil)
}

func parseAntiBECPolicyForm(r *http.Request) (directory.AntiBECPolicy, bool) {
	scopeType := strings.ToLower(strings.TrimSpace(r.PostFormValue("scope_type")))
	scopeID, err := parseOptionalInt64(r.PostFormValue("scope_id"))
	if err != nil || !directory.ValidAntiBECScope(scopeType, scopeID) {
		return directory.AntiBECPolicy{}, false
	}
	maxDist, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue("lookalike_max_distance")))
	if err != nil {
		maxDist = directory.MinAntiBECLookalikeDistance
	}
	return directory.AntiBECPolicy{
		ScopeType:             scopeType,
		ScopeID:               scopeID,
		ExternalTagEnabled:    r.PostFormValue("external_tag_enabled") == "1",
		ExternalBannerEnabled: r.PostFormValue("external_banner_enabled") == "1",
		ExternalBannerHTML:    r.PostFormValue("external_banner_html"),
		ExternalBannerText:    r.PostFormValue("external_banner_text"),
		ExternalSubjectPrefix: r.PostFormValue("external_subject_prefix"),
		Allowlist:             splitLinesOrCommas(r.PostFormValue("allowlist")),
		BECEnabled:            r.PostFormValue("bec_enabled") == "1",
		AutoProtectDirectory:  r.PostFormValue("auto_protect_directory") == "1",
		ProtectOwnDomains:     r.PostFormValue("protect_own_domains") == "1",
		ProtectedDomains:      splitLinesOrCommas(r.PostFormValue("protected_domains")),
		LookalikeMaxDistance:  maxDist,
		VIPAction:             r.PostFormValue("vip_action"),
		LookalikeAction:       r.PostFormValue("lookalike_action"),
	}, true
}

func (s *Server) handleUIDeleteAntiBECPolicy(w http.ResponseWriter, r *http.Request) {
	cl, st, ok := s.uiAntiBECGuard(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	scopeType := strings.ToLower(strings.TrimSpace(r.PostFormValue("scope_type")))
	scopeID, err := parseOptionalInt64(r.PostFormValue("scope_id"))
	if err != nil || !directory.ValidAntiBECScope(scopeType, scopeID) {
		http.Error(w, "invalid scope", http.StatusBadRequest)
		return
	}
	okScope, aErr := s.authorizeAntiBECScope(cl.UserID, scopeType, scopeID, true)
	if aErr != nil || !okScope {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	if deleted, dErr := st.DeleteAntiBECPolicy(scopeType, scopeID); dErr != nil {
		s.renderAntiBECNotice(w, r, cl, "", "antibecUi.invalidPolicy", nil)
		return
	} else if deleted {
		s.recordAudit(r, directory.AuditEvent{
			Category:   "security",
			Action:     "antibec_policy.delete",
			TargetType: "antibec_policy",
			Target:     scopeType + ":" + strconv.FormatInt(scopeID, 10),
		})
	}
	s.renderAntiBECNotice(w, r, cl, "antibecUi.policyDeleted", "", nil)
}

func (s *Server) handleUICreateAntiBECVIP(w http.ResponseWriter, r *http.Request) {
	cl, st, ok := s.uiAntiBECGuard(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	scopeType := strings.ToLower(strings.TrimSpace(r.PostFormValue("scope_type")))
	scopeID, err := parseOptionalInt64(r.PostFormValue("scope_id"))
	if err != nil || !directory.ValidAntiBECScope(scopeType, scopeID) {
		s.renderAntiBECNotice(w, r, cl, "", "antibecUi.invalidPolicy", nil)
		return
	}
	okScope, aErr := s.authorizeAntiBECScope(cl.UserID, scopeType, scopeID, true)
	if aErr != nil || !okScope {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	id, cErr := st.CreateAntiBECVIP(directory.AntiBECVIP{
		ScopeType:   scopeType,
		ScopeID:     scopeID,
		DisplayName: r.PostFormValue("display_name"),
		Email:       r.PostFormValue("email"),
		Aliases:     splitLinesOrCommas(r.PostFormValue("aliases")),
		CreatedBy:   cl.Login,
	})
	if cErr != nil {
		s.renderAntiBECNotice(w, r, cl, "", "antibecUi.invalidPolicy", nil)
		return
	}
	s.recordAudit(r, directory.AuditEvent{Category: "security", Action: "antibec_vip.create", TargetType: "antibec_vip", Target: strconv.FormatInt(id, 10)})
	s.renderAntiBECNotice(w, r, cl, "antibecUi.vipSaved", "", nil)
}

func (s *Server) handleUIDeleteAntiBECVIP(w http.ResponseWriter, r *http.Request) {
	cl, st, ok := s.uiAntiBECGuard(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid VIP id", http.StatusBadRequest)
		return
	}
	vip, found, gErr := st.GetAntiBECVIP(id)
	if gErr != nil || !found {
		http.Error(w, "VIP not found", http.StatusNotFound)
		return
	}
	okScope, aErr := s.authorizeAntiBECScope(cl.UserID, vip.ScopeType, vip.ScopeID, true)
	if aErr != nil || !okScope {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	if deleted, dErr := st.DeleteAntiBECVIP(id); dErr != nil {
		s.fail(w, "server error", dErr, http.StatusInternalServerError)
		return
	} else if deleted {
		s.recordAudit(r, directory.AuditEvent{Category: "security", Action: "antibec_vip.delete", TargetType: "antibec_vip", Target: strconv.FormatInt(id, 10)})
	}
	s.renderAntiBECNotice(w, r, cl, "antibecUi.vipDeleted", "", nil)
}

func (s *Server) handleUITestAntiBEC(w http.ResponseWriter, r *http.Request) {
	cl, st, ok := s.uiAntiBECGuard(w, r)
	if !ok || st == nil {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	domID, err := parseOptionalInt64(r.PostFormValue("domain_id"))
	if err != nil {
		domID = 0
	}
	res, pol, status, msg := s.simulateAntiBEC(cl.UserID, antiBECTestReq{
		DomainID:      domID,
		EnvelopeFrom:  r.PostFormValue("envelope_from"),
		FromHeader:    r.PostFormValue("from_header"),
		ReplyToHeader: r.PostFormValue("reply_to_header"),
		Subject:       r.PostFormValue("subject"),
	})
	if status != http.StatusOK {
		http.Error(w, msg, status)
		return
	}
	if pol.ScopeType != "" && res.Action == "" && res.BECMatched {
		res.Action = pol.VIPAction
	}
	s.renderAntiBECNotice(w, r, cl, "", "", &res)
}

func (s *Server) renderAntiBECNotice(w http.ResponseWriter, r *http.Request, cl claims, noticeKey, errKey string, simResult *antibec.EvalResult) {
	data, allowed, err := s.buildAntiBECPageData(r, cl, noticeKey, errKey, simResult)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	s.render(w, r, "antibec.html", data)
}
