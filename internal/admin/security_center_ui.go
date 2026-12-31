package admin

import (
	"net/http"
	"strings"
	"time"

	"hermex/internal/directory"
)

func (s *Server) securityCenterPageData(r *http.Request, cl claims, notice panelNotice) map[string]any {
	failed := readFailures{}
	data := map[string]any{
		"Nav":        "securityCenter",
		"CSRF":       csrfCookieValue(r),
		"Login":      cl.Login,
		"IsSysAdmin": s.isSystemAdmin(cl.UserID),
		"Notice":     notice,
		"ReadFailed": failed,
		"Filter":     strings.TrimSpace(r.URL.Query().Get("email")),
	}
	cfg, found, err := s.dir.GetSecurityCenterSettings()
	if s.noteRead(failed, "secCenterSettings", "what.securityCenterSettings", err) {
		if !found {
			cfg = directory.DefaultSecurityCenterSettings()
		}
		data["Settings"] = cfg
	}
	s.attachGeoIPPanelData(data)
	s.attachSecurityTxtPanelData(r, cl, data)
	st, ok := s.secCenterStore()
	if !ok {
		return data
	}
	filter := directory.LoginHistoryFilter{
		Email:      strings.TrimSpace(r.URL.Query().Get("email")),
		AlertsOnly: r.URL.Query().Get("alerts_only") == "1",
		Limit:      100,
	}
	events, lErr := st.ListLoginHistory(filter)
	if lErr != nil {
		s.setJITNoticeIfEmpty(data, "secCenter.actionFailed", lErr)
	} else {
		data["Events"] = events
	}
	return data
}

func (s *Server) attachGeoIPPanelData(data map[string]any) {
	st, ok := s.geoipStore()
	if !ok {
		return
	}
	gCfg, gFound, gErr := st.GetGeoIPUpdateSettings()
	if gErr == nil {
		if !gFound {
			gCfg = directory.DefaultGeoIPUpdateSettings()
		}
		data["GeoIPSettings"] = gCfg
	}
	if gList, lErr := st.ListGeoIPUpdateStatuses(); lErr == nil {
		data["GeoIPStatuses"] = gList
	}
}

func (s *Server) attachSecurityTxtPanelData(r *http.Request, cl claims, data map[string]any) {
	for k, v := range s.securityTxtPanelData(r, cl, 0, panelNotice{}) {
		if k != "CSRF" && k != "IsSysAdmin" {
			data[k] = v
		}
	}
}

func (s *Server) handleUISecurityCenter(w http.ResponseWriter, r *http.Request) {
	if !s.uiRequireSystemPage(w, r) {
		return
	}
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return
	}
	s.render(w, r, "security_center.html", s.securityCenterPageData(r, cl, panelNotice{}))
}

func (s *Server) handleUISaveSecurityCenterSettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.render(w, r, "security-center-panel", s.securityCenterPageData(r, cl, errorNotice("secCenter.saveFailed")))
		return
	}
	cfg := directory.SecurityCenterSettings{
		Enabled:                 formCheck(r, "enabled"),
		GeoIPMMDBPath:           strings.TrimSpace(r.PostFormValue("geoip_mmdb_path")),
		AlertEmailEnabled:       formCheck(r, "alert_email_enabled"),
		SuspiciousFailThreshold: formInt(r, "suspicious_fail_threshold"),
		SuspiciousWindowMin:     formInt(r, "suspicious_window_min"),
		RetentionDays:           formInt(r, "retention_days"),
		DedupWindowSec:          formInt(r, "dedup_window_sec"),
	}
	if err := s.dir.SetSecurityCenterSettings(cfg); err != nil {
		s.render(w, r, "security-center-panel", s.securityCenterPageData(r, cl, s.failNotice("secCenter.saveFailed", err)))
		return
	}
	s.auditSecurityCenterAction(r, "security_center_settings.update", "security_center", "global", map[string]any{
		"enabled": cfg.Enabled, "geoip_mmdb_path": cfg.GeoIPMMDBPath, "alert_email_enabled": cfg.AlertEmailEnabled,
		"suspicious_fail_threshold": cfg.SuspiciousFailThreshold, "retention_days": cfg.RetentionDays,
	})
	s.render(w, r, "security-center-panel", s.securityCenterPageData(r, cl, okNotice("secCenter.saved")))
}

func (s *Server) handleUISweepSecurityCenter(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	if _, _, err := s.RunLoginAlertsSweep(r.Context(), time.Now().UTC(), 200); err != nil {
		s.render(w, r, "security-center-panel", s.securityCenterPageData(r, cl, s.failNotice("secCenter.actionFailed", err)))
		return
	}
	s.render(w, r, "security-center-panel", s.securityCenterPageData(r, cl, okNotice("secCenter.swept")))
}
