package admin

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
)

type expiringGrantUIRow struct {
	ID            int64
	OwnerUsername string
	GrantType     string
	Target        string
	ForwardType   int
	Reason        string
	Status        string
	ExpiresAt     int64
	ExpiresStr    string
	PreNotified   bool
	ExpiredNotif  bool
	LastError     string
	CreatedBy     string
	CanWrite      bool
}

func (s *Server) handleUIExpiringGrants(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return
	}
	_, _, readable := s.expGrantDomainScope(cl.UserID)
	if !readable {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	s.render(w, r, "expiring_grants.html", s.expiringGrantsUIData(r, cl, "", ""))
}

func (s *Server) expiringGrantsUIData(r *http.Request, cl claims, errMsg, okMsg string) map[string]any {
	data := map[string]any{
		"Nav": "expiringGrants", "CSRF": csrfCookieValue(r),
		"IsSysAdmin": s.isSystemAdmin(cl.UserID), "Error": errMsg, "OK": okMsg,
	}
	st, ok := s.expiringGrantStore()
	if !ok {
		data["Error"] = "expgrants.unsupported"
		return data
	}
	if pol, err := st.GetExpiringGrantSettings(); err == nil {
		data["Settings"] = pol
	}
	all, domIDs, readable := s.expGrantDomainScope(cl.UserID)
	if !readable {
		return data
	}
	f := directory.ExpiringGrantFilter{
		GrantType: r.URL.Query().Get("grant_type"),
		Status:    r.URL.Query().Get("status"),
		Limit:     200,
	}
	if !all {
		f.DomainIDs = domIDs
	}
	rows, err := st.ListExpiringGrants(f)
	if err != nil {
		data["Error"] = "expgrants.loadFailed"
		return data
	}
	data["Rows"] = s.buildExpiringGrantUIRows(cl.UserID, rows)
	return data
}

func (s *Server) buildExpiringGrantUIRows(userID int64, rows []directory.ExpiringGrant) []expiringGrantUIRow {
	out := make([]expiringGrantUIRow, 0, len(rows))
	for i := range rows {
		g := rows[i]
		out = append(out, expiringGrantUIRow{
			ID: g.ID, OwnerUsername: g.OwnerUsername, GrantType: g.GrantType,
			Target: g.Target, ForwardType: g.ForwardType, Reason: g.Reason,
			Status: g.Status, ExpiresAt: g.ExpiresAt,
			ExpiresStr:   time.Unix(g.ExpiresAt, 0).UTC().Format("2006-01-02 15:04 UTC"),
			PreNotified:  g.PreNotifiedAt > 0,
			ExpiredNotif: g.ExpiredNotifiedAt > 0,
			LastError:    g.LastError, CreatedBy: g.CreatedBy,
			CanWrite: s.canWriteExpiringGrantDomain(userID, g.DomainID),
		})
	}
	return out
}

func (s *Server) handleUISaveExpiringGrantSettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	st, ok := s.expiringGrantStore()
	if !ok {
		s.render(w, r, "expiring_grants.html", s.expiringGrantsUIData(r, cl, "expgrants.unsupported", ""))
		return
	}
	pol := parseExpiringGrantSettingsForm(r)
	if err := st.SetExpiringGrantSettings(pol, cl.Login); err != nil {
		s.render(w, r, "expiring_grants.html", s.expiringGrantsUIData(r, cl, "expgrants.saveFailed", ""))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "expiring_grants.settings", expiringGrantSettingsFields(pol))
	s.render(w, r, "expiring_grants.html", s.expiringGrantsUIData(r, cl, "", "expgrants.settingsSaved"))
}

func parseExpiringGrantSettingsForm(r *http.Request) directory.ExpiringGrantSettings {
	return directory.ExpiringGrantSettings{
		NotificationsEnabled:         isFormTruthy(r.PostFormValue("notifications_enabled")),
		PreExpiryWarningHours:        parseIntOrDefault(r.PostFormValue("pre_expiry_warning_hours"), 24),
		MaxForwardDays:               parseIntOrDefault(r.PostFormValue("max_forward_days"), 0),
		MaxDelegateDays:              parseIntOrDefault(r.PostFormValue("max_delegate_days"), 0),
		RequireExpiryExternalForward: isFormTruthy(r.PostFormValue("require_expiry_external_forward")),
		AllowUserSelfForward:         isFormTruthy(r.PostFormValue("allow_user_self_forward")),
		AllowUserExternalForward:     isFormTruthy(r.PostFormValue("allow_user_external_forward")),
	}
}

func parseIntOrDefault(raw string, def int) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return def
	}
	return n
}

func parseUIExpiryUnix(raw string) (int64, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, true
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 0 {
		return n, true
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04", "2006-01-02 15:04"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC().Unix(), true
		}
	}
	return 0, false
}

func (s *Server) handleUICreateExpiringGrant(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok || !validCSRF(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	st, ok := s.expiringGrantStore()
	if !ok {
		s.render(w, r, "expiring_grants.html", s.expiringGrantsUIData(r, cl, "expgrants.unsupported", ""))
		return
	}
	expUnix, valid := parseUIExpiryUnix(r.PostFormValue("expires_at"))
	if !valid || expUnix <= 0 {
		s.render(w, r, "expiring_grants.html", s.expiringGrantsUIData(r, cl, "expgrants.invalidExpiry", ""))
		return
	}
	in := createExpiringGrantIn{
		OwnerUsername: r.PostFormValue("owner_username"),
		GrantType:     r.PostFormValue("grant_type"),
		Target:        r.PostFormValue("target"),
		ForwardType:   parseIntOrDefault(r.PostFormValue("forward_type"), directory.ForwardCC),
		ExpiresAt:     expUnix,
		Reason:        r.PostFormValue("reason"),
		Access:        r.PostFormValue("access"),
	}
	_, status, msg := s.applyCreateExpiringGrant(st, cl, in)
	if status != 0 {
		s.render(w, r, "expiring_grants.html", s.expiringGrantsUIData(r, cl, msg, ""))
		return
	}
	s.render(w, r, "expiring_grants.html", s.expiringGrantsUIData(r, cl, "", "expgrants.created"))
}

func (s *Server) handleUIExtendExpiringGrant(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok || !validCSRF(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	st, ok := s.expiringGrantStore()
	if !ok {
		s.render(w, r, "expiring_grants.html", s.expiringGrantsUIData(r, cl, "expgrants.unsupported", ""))
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	expUnix, valid := parseUIExpiryUnix(r.PostFormValue("expires_at"))
	if err != nil || id <= 0 || !valid || expUnix <= 0 {
		s.render(w, r, "expiring_grants.html", s.expiringGrantsUIData(r, cl, "expgrants.invalidExpiry", ""))
		return
	}
	_, status, msg := s.applyExtendExpiringGrant(st, cl, id, expUnix)
	if status != 0 {
		s.render(w, r, "expiring_grants.html", s.expiringGrantsUIData(r, cl, msg, ""))
		return
	}
	s.render(w, r, "expiring_grants.html", s.expiringGrantsUIData(r, cl, "", "expgrants.extended"))
}

func (s *Server) handleUIRevokeExpiringGrant(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok || !validCSRF(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	st, ok := s.expiringGrantStore()
	if !ok {
		s.render(w, r, "expiring_grants.html", s.expiringGrantsUIData(r, cl, "expgrants.unsupported", ""))
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.render(w, r, "expiring_grants.html", s.expiringGrantsUIData(r, cl, "expgrants.invalidExpiry", ""))
		return
	}
	if status, msg := s.applyRevokeExpiringGrant(st, cl, id); status != 0 {
		s.render(w, r, "expiring_grants.html", s.expiringGrantsUIData(r, cl, msg, ""))
		return
	}
	s.render(w, r, "expiring_grants.html", s.expiringGrantsUIData(r, cl, "", "expgrants.revoked"))
}

func (s *Server) handleUISweepExpiringGrants(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	if _, err := s.RunExpiringGrantsSweep(r.Context(), time.Now().UTC(), 200); err != nil {
		s.render(w, r, "expiring_grants.html", s.expiringGrantsUIData(r, cl, "expgrants.sweepFailed", ""))
		return
	}
	s.render(w, r, "expiring_grants.html", s.expiringGrantsUIData(r, cl, "", "expgrants.swept"))
}
