package admin

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
)

var jitPermissionCatalog = []string{
	directory.PermSystemAdmin,
	directory.PermComplianceAdmin,
	directory.PermDiscoveryManagement,
	directory.PermSystemAdminRO,
	directory.PermOrgAdmin,
	directory.PermDomainAdmin,
	directory.PermDomainAdminRO,
	directory.PermDomainPurge,
	directory.PermResetPasswd,
	directory.PermAuditReader,
	directory.PermQueueOperator,
	directory.PermQuarantineOperator,
	directory.PermBackupOperator,
	directory.PermImpersonation,
}

func (s *Server) jitPageData(r *http.Request, cl claims, notice panelNotice) map[string]any {
	failed := readFailures{}
	isSys := s.isSystemAdmin(cl.UserID)
	isSysRead := s.isSystemReadAdmin(cl.UserID)
	data := map[string]any{
		"Nav":            "jitAccess",
		"CSRF":           csrfCookieValue(r),
		"Login":          cl.Login,
		"IsSysAdmin":     isSys,
		"IsSysRead":      isSysRead,
		"Notice":         notice,
		"ReadFailed":     failed,
		"PermCatalog":    jitPermissionCatalog,
		"DefaultSetting": directory.DefaultJITAccessSettings(),
	}
	s.fillJITSettingsData(data, failed)
	if st, ok := s.jitStore(); ok {
		s.fillJITMyAndAllData(st, cl, isSysRead, data)
	}
	return data
}

func (s *Server) fillJITSettingsData(data map[string]any, failed readFailures) {
	cfg, found, err := s.dir.GetJITAccessSettings()
	if !s.noteRead(failed, "jitSettings", "what.jitAccessSettings", err) {
		return
	}
	if !found {
		cfg = directory.DefaultJITAccessSettings()
	}
	data["Settings"] = cfg
	allowedMap := make(map[string]bool, len(cfg.AllowedPermissions))
	for _, p := range cfg.AllowedPermissions {
		allowedMap[p] = true
	}
	data["AllowedMap"] = allowedMap
}

func (s *Server) fillJITMyAndAllData(st JITAccessStore, cl claims, isSysRead bool, data map[string]any) {
	myEligs, err := st.ListJITEligibilities(cl.UserID)
	if err != nil {
		s.setJITNoticeIfEmpty(data, "jit.actionFailed", err)
	} else {
		data["MyEligibilities"] = myEligs
	}
	myGrants, err := st.ListJITGrants(directory.JITGrantFilter{UserID: cl.UserID, Limit: 50})
	if err != nil {
		s.setJITNoticeIfEmpty(data, "jit.actionFailed", err)
	} else {
		data["MyGrants"] = myGrants
	}
	if !isSysRead {
		return
	}
	allEligs, err := st.ListJITEligibilities(0)
	if err != nil {
		s.setJITNoticeIfEmpty(data, "jit.actionFailed", err)
	} else {
		data["AllEligibilities"] = allEligs
	}
	allGrants, err := st.ListJITGrants(directory.JITGrantFilter{Limit: 100})
	if err != nil {
		s.setJITNoticeIfEmpty(data, "jit.actionFailed", err)
	} else {
		data["AllGrants"] = allGrants
	}
}

func (s *Server) setJITNoticeIfEmpty(data map[string]any, msg string, err error) {
	cur, ok := data["Notice"].(panelNotice)
	if ok && cur.Text != "" {
		return
	}
	data["Notice"] = s.failNotice(msg, err)
}

func (s *Server) handleUIJIT(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return
	}
	if !s.hasPanelAccess(cl.UserID) && !s.hasJITEligibility(cl.UserID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	s.render(w, r, "jit_access.html", s.jitPageData(r, cl, panelNotice{}))
}

func (s *Server) handleUISaveJITSettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	st, hasStore := s.jitStore()
	if !hasStore {
		s.render(w, r, "jit-panel", s.jitPageData(r, cl, errorNotice("jit.unsupported")))
		return
	}
	if err := r.ParseForm(); err != nil {
		s.render(w, r, "jit-panel", s.jitPageData(r, cl, errorNotice("jit.saveFailed")))
		return
	}
	cfg := directory.JITAccessSettings{
		Enabled:            formCheck(r, "jit_enabled"),
		DefaultDurationMin: formInt(r, "default_duration_min"),
		MaxDurationMin:     formInt(r, "max_duration_min"),
		MinReasonLen:       formInt(r, "min_reason_len"),
		RequireApproval:    formCheck(r, "require_approval"),
		NotifyEnabled:      formCheck(r, "notify_enabled"),
		AllowedPermissions: r.Form["allowed_permissions"],
	}
	if err := st.SetJITAccessSettings(cfg); err != nil {
		s.render(w, r, "jit-panel", s.jitPageData(r, cl, s.failNotice("jit.saveFailed", err)))
		return
	}
	s.auditJITAction(r, "jit_settings.update", "jit_access", "global", map[string]any{
		"enabled": cfg.Enabled, "default_duration_min": cfg.DefaultDurationMin,
		"max_duration_min": cfg.MaxDurationMin, "require_approval": cfg.RequireApproval,
		"allowed_permissions": cfg.AllowedPermissions,
	})
	s.render(w, r, "jit-panel", s.jitPageData(r, cl, okNotice("jit.saved")))
}

func (s *Server) handleUICreateJITEligibility(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	st, hasStore := s.jitStore()
	if !hasStore {
		s.render(w, r, "jit-panel", s.jitPageData(r, cl, errorNotice("jit.unsupported")))
		return
	}
	uid, found, err := s.resolveJITUserID(r.PostFormValue("username"), 0)
	if err != nil || !found {
		s.render(w, r, "jit-panel", s.jitPageData(r, cl, errorNotice("jit.userNotFound")))
		return
	}
	created, err := st.CreateJITEligibility(directory.JITEligibility{
		UserID: uid, Permission: r.PostFormValue("permission"),
		Params: r.PostFormValue("params"), MaxDurationMin: formInt(r, "max_duration_min"),
		RequireApproval: formCheck(r, "require_approval"), Note: r.PostFormValue("note"),
		CreatedBy: cl.Login,
	})
	if err != nil {
		s.render(w, r, "jit-panel", s.jitPageData(r, cl, s.failNotice("jit.eligFailed", err)))
		return
	}
	s.auditJITAction(r, "jit_eligibility.create", "jit_eligibility", strconv.FormatInt(created.ID, 10), map[string]any{
		"user": created.Username, "permission": created.Permission, "params": created.Params,
	})
	s.render(w, r, "jit-panel", s.jitPageData(r, cl, okNotice("jit.eligSaved")))
}

func (s *Server) handleUIDeleteJITEligibility(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	st, hasStore := s.jitStore()
	if !hasStore {
		s.render(w, r, "jit-panel", s.jitPageData(r, cl, errorNotice("jit.unsupported")))
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.render(w, r, "jit-panel", s.jitPageData(r, cl, errorNotice("jit.actionFailed")))
		return
	}
	if _, dErr := st.DeleteJITEligibility(id); dErr != nil {
		s.render(w, r, "jit-panel", s.jitPageData(r, cl, s.failNotice("jit.actionFailed", dErr)))
		return
	}
	s.auditJITAction(r, "jit_eligibility.delete", "jit_eligibility", strconv.FormatInt(id, 10), nil)
	s.render(w, r, "jit-panel", s.jitPageData(r, cl, okNotice("jit.eligDeleted")))
}

func (s *Server) handleUICreateDirectJITGrant(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	st, hasStore := s.jitStore()
	if !hasStore {
		s.render(w, r, "jit-panel", s.jitPageData(r, cl, errorNotice("jit.unsupported")))
		return
	}
	uid, found, err := s.resolveJITUserID(r.PostFormValue("username"), 0)
	if err != nil || !found {
		s.render(w, r, "jit-panel", s.jitPageData(r, cl, errorNotice("jit.userNotFound")))
		return
	}
	perm := strings.TrimSpace(r.PostFormValue("permission"))
	if perm == directory.PermSystemAdmin {
		if queued, notice := s.maybeQueueApprovalUI(r, cl, approvalSpec{
			Action:      directory.ApprovalActionSystemAdminGrant,
			TargetType:  "user",
			TargetLabel: r.PostFormValue("username"),
			Payload: directory.ApprovalSysAdminPayload{
				Kind: "jit_direct", UserID: uid, Username: r.PostFormValue("username"), Permission: perm,
				Params: r.PostFormValue("params"), DurationMin: formInt(r, "duration_min"),
				Reason: r.PostFormValue("reason"), Actor: cl.Login,
			},
		}); queued {
			s.render(w, r, "jit-panel", s.jitPageData(r, cl, notice))
			return
		}
	}
	g, err := st.CreateDirectJITGrant(uid, directory.Permission{
		Name: perm, Params: r.PostFormValue("params"),
	}, formInt(r, "duration_min"), r.PostFormValue("reason"), cl.Login)
	if err != nil {
		s.render(w, r, "jit-panel", s.jitPageData(r, cl, s.failNotice("jit.grantFailed", err)))
		return
	}
	s.auditJITAction(r, "jit_grant.create_direct", "jit_grant", strconv.FormatInt(g.ID, 10), jitGrantAuditDetails(g))
	s.notifyJITGrant(g, "activated")
	s.render(w, r, "jit-panel", s.jitPageData(r, cl, okNotice("jit.grantActivated")))
}

func (s *Server) uiSessionAndCSRF(w http.ResponseWriter, r *http.Request) (claims, bool) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return claims{}, false
	}
	if !validCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return claims{}, false
	}
	return cl, true
}

func (s *Server) handleUIRequestJITGrant(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiSessionAndCSRF(w, r)
	if !ok {
		return
	}
	st, hasStore := s.jitStore()
	if !hasStore {
		s.render(w, r, "jit-panel", s.jitPageData(r, cl, errorNotice("jit.unsupported")))
		return
	}
	g, err := st.RequestJITGrant(cl.UserID, directory.Permission{
		Name: r.PostFormValue("permission"), Params: r.PostFormValue("params"),
	}, formInt(r, "duration_min"), r.PostFormValue("reason"), cl.Login)
	if err != nil {
		s.render(w, r, "jit-panel", s.jitPageData(r, cl, s.failNotice("jit.requestFailed", err)))
		return
	}
	action := "jit_grant.request"
	notice := okNotice("jit.requestSubmitted")
	if g.Status == directory.JITStatusActive {
		action = "jit_grant.activate"
		notice = okNotice("jit.grantActivated")
		s.notifyJITGrant(g, "activated")
	}
	s.auditJITAction(r, action, "jit_grant", strconv.FormatInt(g.ID, 10), jitGrantAuditDetails(g))
	s.render(w, r, "jit-panel", s.jitPageData(r, cl, notice))
}

func (s *Server) handleUIApproveJITGrant(w http.ResponseWriter, r *http.Request) {
	s.handleUIJITDecision(w, r, "approve")
}

func (s *Server) handleUIDenyJITGrant(w http.ResponseWriter, r *http.Request) {
	s.handleUIJITDecision(w, r, "deny")
}

func (s *Server) handleUIRevokeJITGrant(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiSessionAndCSRF(w, r)
	if !ok {
		return
	}
	st, hasStore := s.jitStore()
	if !hasStore {
		s.render(w, r, "jit-panel", s.jitPageData(r, cl, errorNotice("jit.unsupported")))
		return
	}
	id, ok := s.authorizeUIJITRevoke(w, r, st, cl)
	if !ok {
		return
	}
	g, err := st.RevokeJITGrant(id, cl.Login, strings.TrimSpace(r.PostFormValue("note")))
	if err != nil {
		s.render(w, r, "jit-panel", s.jitPageData(r, cl, s.failNotice("jit.actionFailed", err)))
		return
	}
	s.auditJITAction(r, "jit_grant.revoke", "jit_grant", strconv.FormatInt(g.ID, 10), jitGrantAuditDetails(g))
	s.notifyJITGrant(g, "revoked")
	s.render(w, r, "jit-panel", s.jitPageData(r, cl, okNotice("jit.revoked")))
}

func (s *Server) authorizeUIJITRevoke(w http.ResponseWriter, r *http.Request, st JITAccessStore, cl claims) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid grant id", http.StatusBadRequest)
		return 0, false
	}
	cur, found, err := st.GetJITGrant(id)
	if err != nil {
		s.fail(w, "could not load jit grant", err, http.StatusInternalServerError)
		return 0, false
	}
	if !found {
		http.Error(w, "not found", http.StatusNotFound)
		return 0, false
	}
	if cur.UserID != cl.UserID && !s.isSystemAdmin(cl.UserID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return 0, false
	}
	return id, true
}

func (s *Server) handleUIJITDecision(w http.ResponseWriter, r *http.Request, verb string) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	st, hasStore := s.jitStore()
	if !hasStore {
		s.render(w, r, "jit-panel", s.jitPageData(r, cl, errorNotice("jit.unsupported")))
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.render(w, r, "jit-panel", s.jitPageData(r, cl, errorNotice("jit.actionFailed")))
		return
	}
	note := strings.TrimSpace(r.PostFormValue("note"))
	var g directory.JITGrant
	event := "approved"
	if verb == "approve" {
		g, err = st.ApproveJITGrant(id, cl.Login, cl.UserID, note)
	} else {
		event = "denied"
		g, err = st.DenyJITGrant(id, cl.Login, note)
	}
	if err != nil {
		s.render(w, r, "jit-panel", s.jitPageData(r, cl, s.failNotice("jit.actionFailed", err)))
		return
	}
	s.auditJITAction(r, "jit_grant."+verb, "jit_grant", strconv.FormatInt(g.ID, 10), jitGrantAuditDetails(g))
	s.notifyJITGrant(g, event)
	s.render(w, r, "jit-panel", s.jitPageData(r, cl, okNotice("jit.updated")))
}

func (s *Server) handleUISweepJIT(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	if _, err := s.RunJITGrantsSweep(r.Context(), time.Now().UTC(), 200); err != nil {
		s.render(w, r, "jit-panel", s.jitPageData(r, cl, s.failNotice("jit.actionFailed", err)))
		return
	}
	s.render(w, r, "jit-panel", s.jitPageData(r, cl, okNotice("jit.swept")))
}
