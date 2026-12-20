package admin

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mobilepush"
)

func (s *Server) handleUIMobilePushPage(w http.ResponseWriter, r *http.Request) {
	s.renderMobilePushUI(w, r, "mobile_push.html", panelNotice{})
}

func (s *Server) handleUIMobilePushPanel(w http.ResponseWriter, r *http.Request) {
	s.renderMobilePushUI(w, r, "mobile-push-panel", panelNotice{})
}

func (s *Server) renderMobilePushUI(w http.ResponseWriter, r *http.Request, tpl string, note panelNotice) {
	all, allowed, ok := s.uiScopedDomainsPage(w, r)
	if !ok {
		return
	}
	cl, hasClaims := s.uiClaims(r)
	if !hasClaims {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return
	}
	domains, domErr := s.reportDomains(all, allowed)
	selDom := pickSelectedMobilePushDomain(r, all, domains)
	scope := directory.MobilePushScopeGlobal
	if selDom > 0 {
		scope = directory.MobilePushScopeDomain
	}
	cfg, found, cfgErr := s.dir.GetMobilePushConfig(scope, selDom)
	sum, sumErr := s.dir.GetMobilePushSummary(selDom, time.Now().Add(-24*time.Hour).Unix())
	devs, devErr := s.dir.ListMobilePushDevices(directory.MobilePushDeviceFilter{DomainID: selDom, Limit: 100})
	delivs, delErr := s.dir.ListMobilePushDeliveries(directory.MobilePushDeliveryFilter{DomainID: selDom, Limit: 50})
	redDevs := make([]directory.MobilePushDevice, 0, len(devs))
	for i := range devs {
		redDevs = append(redDevs, devs[i].Redacted())
	}
	data := map[string]any{
		"Nav":              "mobilePush",
		"CSRF":             csrfCookieValue(r),
		"Notice":           note,
		"IsSystemAdmin":    all,
		"CanWrite":         s.mobilePushWriteAllowed(cl, scope, selDom),
		"SelectedDomainID": selDom,
		"ConfigFound":      found,
		"Config":           cfg.Redacted(),
		"Domains":          domains,
		"Summary":          sum,
		"Devices":          redDevs,
		"Deliveries":       delivs,
	}
	if domErr != nil || cfgErr != nil || sumErr != nil || devErr != nil || delErr != nil {
		data["LoadError"] = "mobilePush.loadError"
	}
	s.render(w, r, tpl, data)
}

func pickSelectedMobilePushDomain(r *http.Request, all bool, domains []directory.DomainInfo) int64 {
	raw := strings.TrimSpace(r.URL.Query().Get("domain_id"))
	if raw == "" {
		raw = strings.TrimSpace(r.FormValue("domain_id"))
	}
	if id, err := strconv.ParseInt(raw, 10, 64); err == nil && id > 0 {
		return id
	}
	if !all && len(domains) > 0 {
		return domains[0].ID
	}
	return 0
}

func (s *Server) handleUISaveMobilePushConfig(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiProtectedForm(w, r)
	if !ok {
		return
	}
	cfg := mobilePushConfigFromForm(r)
	if !s.mobilePushWriteAllowed(cl, cfg.ScopeType, cfg.DomainID) {
		s.renderMobilePushUI(w, r, "mobile-push-panel", panelNotice{Kind: "error", Text: "mobilePush.forbidden"})
		return
	}
	if _, err := s.dir.UpsertMobilePushConfig(cfg); err != nil {
		s.renderMobilePushUI(w, r, "mobile-push-panel", panelNotice{Kind: "error", Text: "mobilePush.saveError"})
		return
	}
	s.renderMobilePushUI(w, r, "mobile-push-panel", panelNotice{Kind: "ok", Text: "mobilePush.saved"})
}

func mobilePushConfigFromForm(r *http.Request) directory.MobilePushConfig {
	domID, err := parseOptionalID(r.FormValue("domain_id"))
	if err != nil {
		domID = 0
	}
	scope := directory.MobilePushScopeGlobal
	if domID > 0 {
		scope = directory.MobilePushScopeDomain
	}
	cfg := directory.DefaultMobilePushConfig(scope, domID)
	cfg.Enabled = formBool(r, "enabled")
	cfg.PayloadMode = r.FormValue("payload_mode")
	cfg.CoalesceSeconds = formIntDefault(r, "coalesce_seconds", 5)
	cfg.MaxDevicesPerUser = formIntDefault(r, "max_devices_per_user", 10)
	cfg.MaxAttempts = formIntDefault(r, "max_attempts", 5)
	cfg.DeliveryRetentionDays = formIntDefault(r, "delivery_retention_days", 14)
	cfg.APNSEnabled = formBool(r, "apns_enabled")
	cfg.APNSAuthMode = r.FormValue("apns_auth_mode")
	cfg.APNSEnvironment = r.FormValue("apns_environment")
	cfg.APNSTeamID = r.FormValue("apns_team_id")
	cfg.APNSKeyID = r.FormValue("apns_key_id")
	cfg.APNSTopic = r.FormValue("apns_topic")
	cfg.APNSPrivateKeyPEM = r.FormValue("apns_private_key_pem")
	cfg.APNSCertPEM = r.FormValue("apns_cert_pem")
	cfg.APNSCertKeyPEM = r.FormValue("apns_cert_key_pem")
	cfg.FCMEnabled = formBool(r, "fcm_enabled")
	cfg.FCMProjectID = r.FormValue("fcm_project_id")
	cfg.FCMServiceAccount = r.FormValue("fcm_service_account_json")
	cfg.UnifiedPushEnabled = formBool(r, "unifiedpush_enabled")
	cfg.UnifiedPushAllowedHosts = r.FormValue("unifiedpush_allowed_hosts")
	cfg.UnifiedPushBlockedHosts = r.FormValue("unifiedpush_blocked_hosts")
	cfg.UnifiedPushRequireEncryption = formBool(r, "unifiedpush_require_encryption")
	cfg.UnifiedPushVAPIDEnabled = formBool(r, "unifiedpush_vapid_enabled")
	return cfg
}

func (s *Server) handleUIDeleteMobilePushConfig(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiProtectedForm(w, r)
	if !ok {
		return
	}
	domID, err := parseOptionalID(r.FormValue("domain_id"))
	if err != nil || domID <= 0 || !s.mobilePushWriteAllowed(cl, directory.MobilePushScopeDomain, domID) {
		s.renderMobilePushUI(w, r, "mobile-push-panel", panelNotice{Kind: "error", Text: "mobilePush.forbidden"})
		return
	}
	if _, derr := s.dir.DeleteMobilePushConfig(domID); derr != nil {
		s.renderMobilePushUI(w, r, "mobile-push-panel", panelNotice{Kind: "error", Text: "mobilePush.saveError"})
		return
	}
	s.renderMobilePushUI(w, r, "mobile-push-panel", panelNotice{Kind: "ok", Text: "mobilePush.overrideDeleted"})
}

func (s *Server) handleUIDispatchMobilePush(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiProtectedForm(w, r)
	if !ok {
		return
	}
	if !s.isSystemAdmin(cl.UserID) {
		s.renderMobilePushUI(w, r, "mobile-push-panel", panelNotice{Kind: "error", Text: "mobilePush.forbidden"})
		return
	}
	disp := mobilepush.NewDispatcher(s.dir, "", s.secret, s.logger)
	if _, err := disp.DispatchDue(r.Context(), 50, 4, time.Now().Unix()); err != nil {
		s.renderMobilePushUI(w, r, "mobile-push-panel", panelNotice{Kind: "error", Text: "mobilePush.dispatchError"})
		return
	}
	s.renderMobilePushUI(w, r, "mobile-push-panel", panelNotice{Kind: "ok", Text: "mobilePush.dispatched"})
}

func (s *Server) handleUIPruneDeadMobilePush(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiProtectedForm(w, r)
	if !ok {
		return
	}
	domID, err := parseOptionalID(r.FormValue("domain_id"))
	if err != nil {
		domID = 0
	}
	scope := directory.MobilePushScopeGlobal
	if domID > 0 {
		scope = directory.MobilePushScopeDomain
	}
	if !s.mobilePushWriteAllowed(cl, scope, domID) {
		s.renderMobilePushUI(w, r, "mobile-push-panel", panelNotice{Kind: "error", Text: "mobilePush.forbidden"})
		return
	}
	if _, perr := s.dir.PruneInvalidMobilePushDevices(domID); perr != nil {
		s.renderMobilePushUI(w, r, "mobile-push-panel", panelNotice{Kind: "error", Text: "mobilePush.saveError"})
		return
	}
	s.renderMobilePushUI(w, r, "mobile-push-panel", panelNotice{Kind: "ok", Text: "mobilePush.pruned"})
}

func (s *Server) handleUITestMobilePushDevice(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiProtectedForm(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	dev, found, gerr := s.dir.GetMobilePushDevice(id)
	if err != nil || gerr != nil || !found || !s.mobilePushWriteAllowed(cl, directory.MobilePushScopeDomain, dev.DomainID) {
		s.renderMobilePushUI(w, r, "mobile-push-panel", panelNotice{Kind: "error", Text: "mobilePush.forbidden"})
		return
	}
	disp := mobilepush.NewDispatcher(s.dir, "", s.secret, s.logger)
	res, serr := disp.SendTest(r.Context(), dev, time.Now().Unix())
	if serr != nil || res.Outcome != mobilepush.OutcomeDelivered {
		s.renderMobilePushUI(w, r, "mobile-push-panel", panelNotice{Kind: "error", Text: "mobilePush.testFailed"})
		return
	}
	s.renderMobilePushUI(w, r, "mobile-push-panel", panelNotice{Kind: "ok", Text: "mobilePush.testOk"})
}

func (s *Server) handleUIDeleteMobilePushDevice(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiProtectedForm(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	dev, found, gerr := s.dir.GetMobilePushDevice(id)
	if err != nil || gerr != nil || !found || !s.mobilePushWriteAllowed(cl, directory.MobilePushScopeDomain, dev.DomainID) {
		s.renderMobilePushUI(w, r, "mobile-push-panel", panelNotice{Kind: "error", Text: "mobilePush.forbidden"})
		return
	}
	if _, derr := s.dir.DeleteMobilePushDevice(id); derr != nil {
		s.renderMobilePushUI(w, r, "mobile-push-panel", panelNotice{Kind: "error", Text: "mobilePush.saveError"})
		return
	}
	s.renderMobilePushUI(w, r, "mobile-push-panel", panelNotice{Kind: "ok", Text: "mobilePush.deviceDeleted"})
}

func (s *Server) uiProtectedForm(w http.ResponseWriter, r *http.Request) (claims, bool) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return claims{}, false
	}
	if !validCSRF(r) {
		http.Error(w, "invalid csrf", http.StatusForbidden)
		return claims{}, false
	}
	return cl, true
}

func formBool(r *http.Request, name string) bool {
	v := strings.ToLower(strings.TrimSpace(r.FormValue(name)))
	return v == "1" || v == "true" || v == "on" || v == "yes"
}
