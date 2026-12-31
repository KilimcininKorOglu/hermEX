package admin

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/serve"
	"hermex/internal/systpl"
)

// SecurityCenterStore is the optional directory capability backing login history,
// alert sweeps, and one-click session/token revocation.
type SecurityCenterStore interface {
	directory.LoginHistoryRecorder
	GetSecurityCenterSettings() (directory.SecurityCenterSettings, bool, error)
	SetSecurityCenterSettings(s directory.SecurityCenterSettings) error
	GetUserSecurityEmailAlerts(email string) (bool, error)
	SetUserSecurityEmailAlerts(email string, enabled bool) error
	ListLoginHistory(f directory.LoginHistoryFilter) ([]directory.LoginEvent, error)
	ListUnnotifiedLoginAlerts(limit int) ([]directory.LoginEvent, error)
	MarkLoginAlertNotified(id, whenUnix int64) error
	PurgeOldLoginHistory(cutoffUnix int64) (int64, error)
	RevokeAllUserAccess(email, keepWebmailJTI string) (directory.RevokeAllSummary, error)
}

func (s *Server) secCenterStore() (SecurityCenterStore, bool) {
	st, ok := s.dir.(SecurityCenterStore)
	return st, ok
}

func (s *Server) recordAdminLogin(r *http.Request, login, authMethod, outcome string) {
	if s.dir == nil || strings.TrimSpace(login) == "" {
		return
	}
	ip := ""
	ua := ""
	if r != nil {
		ip = serve.ClientAddr(r)
		ua = r.Header.Get("User-Agent")
	}
	directory.RecordProtocolLogin(s.dir, directory.LoginEventInput{
		Email:      login,
		Protocol:   "admin",
		AuthMethod: authMethod,
		Outcome:    outcome,
		ClientIP:   ip,
		UserAgent:  ua,
	})
}

func (s *Server) registerSecurityCenterRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/security-center/settings", s.protect(s.requireSystemRead(s.handleGetSecurityCenterSettings)))
	mux.Handle("PUT /admin/security-center/settings", s.protect(s.requireSystem(s.handleSetSecurityCenterSettings)))
	mux.Handle("GET /admin/security-center/geoip", s.protect(s.requireSystemRead(s.handleGetGeoIPUpdate)))
	mux.Handle("PUT /admin/security-center/geoip", s.protect(s.requireSystem(s.handleSetGeoIPUpdate)))
	mux.Handle("POST /admin/security-center/geoip/update", s.protect(s.requireSystem(s.handleRunGeoIPUpdate)))
	mux.Handle("GET /admin/security-center/login-history", s.protect(s.requireSystemRead(s.handleAdminListLoginHistory)))
	mux.Handle("POST /admin/security-center/sweep", s.protect(s.requireSystem(s.handleRunLoginAlertsSweep)))
	mux.Handle("POST /admin/users/{email}/revoke-all-access", s.protect(s.requireUserScope(s.handleAdminRevokeAllAccess)))

	mux.HandleFunc("GET /admin/ui/security-center", s.handleUISecurityCenter)
	mux.HandleFunc("POST /admin/ui/security-center/settings", s.handleUISaveSecurityCenterSettings)
	mux.HandleFunc("POST /admin/ui/security-center/geoip", s.handleUISaveGeoIPUpdate)
	mux.HandleFunc("POST /admin/ui/security-center/geoip/update", s.handleUIRunGeoIPUpdate)
	mux.HandleFunc("POST /admin/ui/security-center/sweep", s.handleUISweepSecurityCenter)
	s.registerSecurityTxtRoutes(mux)
}

type secCenterSettingsPatch struct {
	Enabled                 *bool   `json:"enabled"`
	GeoIPMMDBPath           *string `json:"geoip_mmdb_path"`
	AlertEmailEnabled       *bool   `json:"alert_email_enabled"`
	SuspiciousFailThreshold *int    `json:"suspicious_fail_threshold"`
	SuspiciousWindowMin     *int    `json:"suspicious_window_min"`
	RetentionDays           *int    `json:"retention_days"`
	DedupWindowSec          *int    `json:"dedup_window_sec"`
}

func mergeSecCenterPatch(base directory.SecurityCenterSettings, req secCenterSettingsPatch) directory.SecurityCenterSettings {
	if req.Enabled != nil {
		base.Enabled = *req.Enabled
	}
	if req.GeoIPMMDBPath != nil {
		base.GeoIPMMDBPath = *req.GeoIPMMDBPath
	}
	if req.AlertEmailEnabled != nil {
		base.AlertEmailEnabled = *req.AlertEmailEnabled
	}
	if req.SuspiciousFailThreshold != nil {
		base.SuspiciousFailThreshold = *req.SuspiciousFailThreshold
	}
	if req.SuspiciousWindowMin != nil {
		base.SuspiciousWindowMin = *req.SuspiciousWindowMin
	}
	if req.RetentionDays != nil {
		base.RetentionDays = *req.RetentionDays
	}
	if req.DedupWindowSec != nil {
		base.DedupWindowSec = *req.DedupWindowSec
	}
	return base
}

func (s *Server) handleGetSecurityCenterSettings(w http.ResponseWriter, r *http.Request) {
	cfg, found, err := s.dir.GetSecurityCenterSettings()
	if err != nil {
		s.fail(w, "could not read security center settings", err, http.StatusInternalServerError)
		return
	}
	if !found {
		cfg = directory.DefaultSecurityCenterSettings()
	}
	writeJSON(w, cfg)
}

func (s *Server) handleSetSecurityCenterSettings(w http.ResponseWriter, r *http.Request) {
	var req secCenterSettingsPatch
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	cur, found, err := s.dir.GetSecurityCenterSettings()
	if err != nil {
		s.fail(w, "could not read security center settings", err, http.StatusInternalServerError)
		return
	}
	if !found {
		cur = directory.DefaultSecurityCenterSettings()
	}
	cfg := mergeSecCenterPatch(cur, req)
	if err := s.dir.SetSecurityCenterSettings(cfg); err != nil {
		if errors.Is(err, directory.ErrInvalidSecurityCenterSettings) {
			http.Error(w, "invalid security center settings", http.StatusBadRequest)
			return
		}
		s.fail(w, "could not save security center settings", err, http.StatusInternalServerError)
		return
	}
	if saved, ok, gErr := s.dir.GetSecurityCenterSettings(); gErr == nil && ok {
		cfg = saved
	}
	s.auditSecurityCenterAction(r, "security_center_settings.update", "security_center", "global", map[string]any{
		"enabled":                   cfg.Enabled,
		"geoip_mmdb_path":           cfg.GeoIPMMDBPath,
		"alert_email_enabled":       cfg.AlertEmailEnabled,
		"suspicious_fail_threshold": cfg.SuspiciousFailThreshold,
		"suspicious_window_min":     cfg.SuspiciousWindowMin,
		"retention_days":            cfg.RetentionDays,
		"dedup_window_sec":          cfg.DedupWindowSec,
	})
	writeJSON(w, cfg)
}

func (s *Server) handleAdminListLoginHistory(w http.ResponseWriter, r *http.Request) {
	st, ok := s.secCenterStore()
	if !ok {
		http.Error(w, "security center unsupported", http.StatusNotImplemented)
		return
	}
	q := r.URL.Query()
	limit := 100
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed <= 0 || parsed > 500 {
			http.Error(w, "invalid limit", http.StatusBadRequest)
			return
		}
		limit = parsed
	}
	items, err := st.ListLoginHistory(directory.LoginHistoryFilter{
		Email:      q.Get("email"),
		Protocol:   q.Get("protocol"),
		Outcome:    q.Get("outcome"),
		AlertsOnly: q.Get("alerts_only") == "1" || strings.EqualFold(q.Get("alerts_only"), "true"),
		Limit:      limit,
	})
	if err != nil {
		s.fail(w, "could not list login history", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"events": items})
}

func (s *Server) handleAdminRevokeAllAccess(w http.ResponseWriter, r *http.Request) {
	st, ok := s.secCenterStore()
	if !ok {
		http.Error(w, "security center unsupported", http.StatusNotImplemented)
		return
	}
	email := strings.ToLower(strings.TrimSpace(r.PathValue("email")))
	if email == "" {
		http.Error(w, "missing email", http.StatusBadRequest)
		return
	}
	if _, found, err := s.dir.UserID(email); err != nil {
		s.fail(w, "user lookup failed", err, http.StatusInternalServerError)
		return
	} else if !found {
		http.Error(w, "user not found", http.StatusNotFound)
		return
	}
	sum, err := st.RevokeAllUserAccess(email, "")
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "user not found", http.StatusNotFound)
			return
		}
		s.fail(w, "could not revoke sessions and tokens", err, http.StatusInternalServerError)
		return
	}
	s.auditSecurityCenterAction(r, "security.admin_revoke_all_access", "user", email, map[string]any{
		"webmail_sessions": sum.WebmailSessions,
		"admin_sessions":   sum.AdminSessions,
		"oauth_grants":     sum.OAuthGrants,
		"app_passwords":    sum.AppPasswords,
		"user_mcp_tokens":  sum.UserMCPTokens,
	})
	writeJSON(w, map[string]any{"email": email, "revoked": sum})
}

func (s *Server) handleRunLoginAlertsSweep(w http.ResponseWriter, r *http.Request) {
	notified, purged, err := s.RunLoginAlertsSweep(r.Context(), time.Now().UTC(), 200)
	if err != nil {
		s.fail(w, "login alert sweep failed", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"notified": notified, "purged": purged})
}

// RunLoginAlertsSweep delivers warning emails for unnotified new-device or
// suspicious login events and purges login_history rows past retention_days.
func (s *Server) RunLoginAlertsSweep(ctx context.Context, now time.Time, limit int) (notified int, purged int64, err error) {
	st, ok := s.secCenterStore()
	if !ok {
		return 0, 0, nil
	}
	cfg, _, err := st.GetSecurityCenterSettings()
	if err != nil {
		return 0, 0, err
	}
	notified = s.processLoginAlertNotifications(ctx, st, cfg, now, limit)
	cutoff := now.Unix() - int64(cfg.RetentionDays)*86400
	purged, err = st.PurgeOldLoginHistory(cutoff)
	return notified, purged, err
}

func (s *Server) processLoginAlertNotifications(ctx context.Context, st SecurityCenterStore, cfg directory.SecurityCenterSettings, now time.Time, limit int) int {
	if !cfg.Enabled || !cfg.AlertEmailEnabled || s.expGrantSender == nil {
		return 0
	}
	alerts, err := st.ListUnnotifiedLoginAlerts(limit)
	if err != nil {
		s.warnSecCenter("security_center.list_alerts_failed", logging.Fields{"err": err.Error()})
		return 0
	}
	notified := 0
	for _, ev := range alerts {
		if s.deliverOneLoginAlert(ctx, st, ev, now.Unix()) {
			notified++
		}
	}
	return notified
}

func (s *Server) deliverOneLoginAlert(ctx context.Context, st SecurityCenterStore, ev directory.LoginEvent, nowUnix int64) bool {
	if ev.Email == "" {
		return false
	}
	wantEmail, err := st.GetUserSecurityEmailAlerts(ev.Email)
	if err != nil {
		return false
	}
	if !wantEmail {
		if mErr := st.MarkLoginAlertNotified(ev.ID, nowUnix); mErr != nil {
			s.warnSecCenter("security_center.mark_notified_failed", logging.Fields{"id": ev.ID, "err": mErr.Error()})
		}
		return false
	}
	if !s.sendLoginAlertEmail(ctx, ev) {
		return false
	}
	if mErr := st.MarkLoginAlertNotified(ev.ID, nowUnix); mErr != nil {
		s.warnSecCenter("security_center.mark_notified_failed", logging.Fields{"id": ev.ID, "err": mErr.Error()})
	}
	return true
}

func (s *Server) sendLoginAlertEmail(ctx context.Context, ev directory.LoginEvent) bool {
	fromHeader := s.notificationFromHeader(ev.Email)
	lang, tz := s.notificationUserLangAndTZ(ev.Email)
	when := time.Unix(ev.CreatedAt, 0).UTC()
	rendered, useTpl, err := systpl.RenderSecurityAlert(s.dir, systpl.SecurityAlertInput{
		UserEmail:  ev.Email,
		Protocol:   ev.Protocol,
		AuthMethod: ev.AuthMethod,
		ClientIP:   ev.ClientIP,
		Location:   ev.LocationLabel,
		Device:     ev.DeviceLabel,
		UserAgent:  ev.UserAgent,
		Reason:     ev.AlertReason,
		EventTime:  when,
		BaseURL:    s.notificationBaseURL(),
		Lang:       lang,
		Timezone:   tz,
	})
	if err != nil {
		s.warnSecCenter("security_center.alert_render_failed", logging.Fields{"id": ev.ID, "err": err.Error()})
		return false
	}
	if !useTpl {
		return true
	}
	raw, err := systpl.BuildMultipartEmail(fromHeader, ev.Email, rendered.Subject, rendered.Text, rendered.HTML, "auto-generated", "", when)
	if err != nil {
		s.warnSecCenter("security_center.alert_build_failed", logging.Fields{"id": ev.ID, "err": err.Error()})
		return false
	}
	if err := s.expGrantSender(ctx, ev.Email, raw); err != nil {
		s.warnSecCenter("security_center.alert_mail_failed", logging.Fields{"id": ev.ID, "err": err.Error()})
		return false
	}
	return true
}

func (s *Server) auditSecurityCenterAction(r *http.Request, action, targetType, target string, details map[string]any) {
	s.recordAudit(r, directory.AuditEvent{
		Category:    "security",
		Action:      action,
		TargetType:  targetType,
		Target:      target,
		DetailsJSON: encodeSanitizedDetails(details),
	})
}

func (s *Server) warnSecCenter(name string, fields logging.Fields) {
	if s.logger != nil {
		s.logger.Warn(logging.Admin, name, fields)
	}
}
