package webmailapi

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/serve"
)

type securityCenterStore interface {
	directory.LoginHistoryRecorder
	GetSecurityCenterSettings() (directory.SecurityCenterSettings, bool, error)
	GetUserSecurityEmailAlerts(email string) (bool, error)
	SetUserSecurityEmailAlerts(email string, enabled bool) error
	GetUserSecurityCounts(email string, nowUnix int64) (directory.SecurityAccessCounts, error)
	ListLoginHistory(f directory.LoginHistoryFilter) ([]directory.LoginEvent, error)
	DismissLoginAlerts(email string, id int64) (int64, error)
	RevokeAllUserAccess(email, keepWebmailJTI string) (directory.RevokeAllSummary, error)
}

func (s *Server) recordWebmailLogin(r *http.Request, email, authMethod, outcome string) {
	if strings.TrimSpace(email) == "" {
		return
	}
	ip := ""
	ua := ""
	if r != nil {
		ip = clientIPOnly(serve.ClientAddr(r))
		ua = r.Header.Get("User-Agent")
	}
	directory.RecordProtocolLogin(s.auth, directory.LoginEventInput{
		Email:      email,
		Protocol:   "webmail",
		AuthMethod: authMethod,
		Outcome:    outcome,
		ClientIP:   ip,
		UserAgent:  ua,
	})
}

func (s *Server) securitySession(w http.ResponseWriter, r *http.Request) (sessionClaims, securityCenterStore, bool) {
	c, ok := s.session(r)
	if !ok || c.Pending {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return sessionClaims{}, nil, false
	}
	st, ok := s.auth.(securityCenterStore)
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "security center unsupported"})
		return sessionClaims{}, nil, false
	}
	return c, st, true
}

func (s *Server) handleGetSecurityCenter(w http.ResponseWriter, r *http.Request) {
	c, st, ok := s.securitySession(w, r)
	if !ok {
		return
	}
	now := time.Now().Unix()
	cfg, _, err := st.GetSecurityCenterSettings()
	if err != nil {
		logError("security-center-settings", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to read security settings"})
		return
	}
	emailAlerts, err := st.GetUserSecurityEmailAlerts(c.Email)
	if err != nil {
		logError("security-center-prefs", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to read security preferences"})
		return
	}
	counts, err := st.GetUserSecurityCounts(c.Email, now)
	if err != nil {
		logError("security-center-counts", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to read session counts"})
		return
	}
	history, err := st.ListLoginHistory(directory.LoginHistoryFilter{Email: c.Email, Limit: 30})
	if err != nil {
		logError("security-center-history", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to read login history"})
		return
	}
	alerts, err := st.ListLoginHistory(directory.LoginHistoryFilter{Email: c.Email, AlertsOnly: true, Limit: 20})
	if err != nil {
		logError("security-center-alerts", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to read security alerts"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"email_alerts":       emailAlerts,
		"policy_alert_email": cfg.AlertEmailEnabled,
		"policy_enabled":     cfg.Enabled,
		"current_session_id": c.Jti,
		"counts":             counts,
		"alerts":             alerts,
		"login_history":      history,
	})
}

func (s *Server) handleGetLoginHistory(w http.ResponseWriter, r *http.Request) {
	c, st, ok := s.securitySession(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	limit := 50
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed <= 0 || parsed > 200 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid limit"})
			return
		}
		limit = parsed
	}
	items, err := st.ListLoginHistory(directory.LoginHistoryFilter{
		Email:      c.Email,
		Protocol:   q.Get("protocol"),
		Outcome:    q.Get("outcome"),
		AlertsOnly: q.Get("alerts_only") == "1" || strings.EqualFold(q.Get("alerts_only"), "true"),
		Limit:      limit,
	})
	if err != nil {
		logError("login-history-list", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to list login history"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": items})
}

func (s *Server) handlePutSecurityPrefs(w http.ResponseWriter, r *http.Request) {
	c, st, ok := s.securitySession(w, r)
	if !ok {
		return
	}
	var req struct {
		EmailAlerts bool `json:"email_alerts"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	if err := st.SetUserSecurityEmailAlerts(c.Email, req.EmailAlerts); err != nil {
		logError("security-prefs-save", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to save preferences"})
		return
	}
	s.recordWebmailAudit(r, c.Jti, c.Email, directory.AuditActorOwner, "security.prefs_update", directory.AuditOutcomeSuccess, c.Email, map[string]any{
		"email_alerts": req.EmailAlerts,
	})
	writeJSON(w, http.StatusOK, map[string]any{"email_alerts": req.EmailAlerts})
}

func (s *Server) handleDismissSecurityAlerts(w http.ResponseWriter, r *http.Request) {
	c, st, ok := s.securitySession(w, r)
	if !ok {
		return
	}
	var req struct {
		ID int64 `json:"id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	if req.ID < 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
		return
	}
	dismissed, err := st.DismissLoginAlerts(c.Email, req.ID)
	if err != nil {
		logError("security-alerts-dismiss", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to dismiss alerts"})
		return
	}
	s.recordWebmailAudit(r, c.Jti, c.Email, directory.AuditActorOwner, "security.alerts_dismiss", directory.AuditOutcomeSuccess, c.Email, map[string]any{
		"id": req.ID, "dismissed": dismissed,
	})
	writeJSON(w, http.StatusOK, map[string]any{"dismissed": dismissed})
}

func (s *Server) handleRevokeAllAccess(w http.ResponseWriter, r *http.Request) {
	c, st, ok := s.securitySession(w, r)
	if !ok {
		return
	}
	var req struct {
		KeepCurrent *bool `json:"keep_current"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	keepCurrent := true
	if req.KeepCurrent != nil {
		keepCurrent = *req.KeepCurrent
	}
	keepJTI := ""
	if keepCurrent {
		keepJTI = c.Jti
	}
	summary, err := st.RevokeAllUserAccess(c.Email, keepJTI)
	if err != nil {
		logError("security-revoke-all", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to revoke sessions and tokens"})
		return
	}
	s.recordWebmailAudit(r, c.Jti, c.Email, directory.AuditActorOwner, "security.revoke_all_access", directory.AuditOutcomeSuccess, c.Email, map[string]any{
		"keep_current":     keepCurrent,
		"webmail_sessions": summary.WebmailSessions,
		"admin_sessions":   summary.AdminSessions,
		"oauth_grants":     summary.OAuthGrants,
		"app_passwords":    summary.AppPasswords,
		"user_mcp_tokens":  summary.UserMCPTokens,
	})
	if !keepCurrent {
		s.clearBrowserSessionCookies(w)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"keep_current": keepCurrent,
		"revoked":      summary,
	})
}
