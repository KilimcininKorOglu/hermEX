package admin

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
)

type idSet map[int64]bool

func (s idSet) Has(id int64) bool {
	return s[id]
}

func (s *Server) dnsblPageData(r *http.Request, userID int64, notice panelNotice) map[string]any {
	cfg, cfgErr := s.dir.GetDNSBLMonitorSettings()
	providers, pErr := s.dir.ListDNSBLProviders()
	statuses, stErr := s.dir.ListDNSBLIPStatuses()
	stats, statsErr := s.dir.GetDNSBLMonitorStats()
	runs, rErr := s.dir.ListDNSBLCheckRuns(25)
	targets, tErr := s.dir.ListAlertTargets()
	selected := idSet{}
	for i := range cfg.AlertTargetIDs {
		selected[cfg.AlertTargetIDs[i]] = true
	}
	data := map[string]any{
		"Nav":             "dnsblReputation",
		"CSRF":            csrfCookieValue(r),
		"Settings":        cfg,
		"Providers":       providers,
		"Statuses":        statuses,
		"Stats":           stats,
		"Runs":            runs,
		"AlertTargets":    targets,
		"SelectedTargets": selected,
		"Notice":          notice,
		"IsSystemAdmin":   s.isSystemAdmin(userID),
		"CanOperate":      s.canOperateQueue(userID),
	}
	if cfgErr != nil || pErr != nil || stErr != nil || statsErr != nil || rErr != nil || tErr != nil {
		data["LoadError"] = "dnsblMon.unread"
	}
	return data
}

func (s *Server) handleUIDNSBLPage(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapPage(s.canReadQueue, w, r)
	if !ok {
		return
	}
	s.render(w, r, "dnsbl_reputation.html", s.dnsblPageData(r, cl.UserID, panelNotice{}))
}

func (s *Server) renderDNSBLPanel(w http.ResponseWriter, r *http.Request, userID int64, notice panelNotice) {
	s.render(w, r, "dnsbl-panel", s.dnsblPageData(r, userID, notice))
}

func (s *Server) handleUISaveDNSBLSettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderDNSBLPanel(w, r, cl.UserID, s.failNotice("dnsblMon.settingsFailed", err))
		return
	}
	cur, err := s.dir.GetDNSBLMonitorSettings()
	if err != nil {
		s.renderDNSBLPanel(w, r, cl.UserID, s.failNotice("dnsblMon.settingsFailed", err))
		return
	}
	next := dnsblSettingsFromForm(r, cur)
	if err := s.dir.SetDNSBLMonitorSettings(next); err != nil {
		s.renderDNSBLPanel(w, r, cl.UserID, s.failNotice("dnsblMon.settingsFailed", err))
		return
	}
	s.renderDNSBLPanel(w, r, cl.UserID, okNotice("dnsblMon.settingsSaved"))
}

func dnsblSettingsFromForm(r *http.Request, cur directory.DNSBLMonitorSettings) directory.DNSBLMonitorSettings {
	next := cur
	next.Enabled = r.PostFormValue("enabled") == "1"
	next.VerifyRFC5782 = r.PostFormValue("verify_rfc5782") == "1"
	next.IncludeServerIPs = r.PostFormValue("include_server_ips") == "1"
	next.AutoPauseEnabled = r.PostFormValue("auto_pause_enabled") == "1"
	next.PreventPauseLastIP = r.PostFormValue("prevent_pause_last_ip") == "1"
	next.AutoResumeOnDelist = r.PostFormValue("auto_resume_on_delist") == "1"
	next.NotifyOnDelist = r.PostFormValue("notify_on_delist") == "1"
	next.IntervalMinutes = formInt(r, "interval_minutes")
	next.DNSTimeoutSec = formInt(r, "dns_timeout_sec")
	next.AutoPauseMinHits = formInt(r, "auto_pause_min_hits")
	next.HistoryRetentionDays = formInt(r, "history_retention_days")
	next.ExtraIPs = splitCSVTrimmed(r.PostFormValue("extra_ips"))
	next.AlertTargetIDs = parseFormIDSlice(r.PostForm["alert_target_ids"])
	return next
}

func splitCSVTrimmed(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for i := range parts {
		clean := strings.TrimSpace(parts[i])
		if clean != "" {
			out = append(out, clean)
		}
	}
	return out
}

func parseFormIDSlice(vals []string) []int64 {
	out := make([]int64, 0, len(vals))
	for i := range vals {
		id, err := strconv.ParseInt(strings.TrimSpace(vals[i]), 10, 64)
		if err == nil && id > 0 {
			out = append(out, id)
		}
	}
	return out
}

func (s *Server) handleUIRunDNSBLSweep(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canOperateQueue, w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	run, err := s.RunDNSBLSweep(ctx, "manual", "", true, cl.Login)
	if err != nil {
		s.renderDNSBLPanel(w, r, cl.UserID, s.failNotice("dnsblMon.sweepFailed", err))
		return
	}
	s.renderDNSBLPanel(w, r, cl.UserID, okNotice(msg("dnsblMon.sweepDone", run.Summary)))
}

func (s *Server) handleUICreateDNSBLProvider(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	weight := formInt(r, "weight")
	if weight <= 0 {
		weight = 100
	}
	p := directory.DNSBLProvider{
		Zone:          r.PostFormValue("zone"),
		Name:          r.PostFormValue("name"),
		InfoURL:       r.PostFormValue("info_url"),
		Weight:        weight,
		IPv6Supported: r.PostFormValue("ipv6_supported") == "1",
		Enabled:       r.PostFormValue("enabled") == "1",
		ExpectedCodes: splitCSVTrimmed(r.PostFormValue("expected_codes")),
		QueryKey:      strings.TrimSpace(r.PostFormValue("query_key")),
	}
	if _, err := s.dir.CreateDNSBLProvider(p); err != nil {
		s.renderDNSBLPanel(w, r, cl.UserID, s.failNotice("dnsblMon.providerSaveFailed", err))
		return
	}
	s.renderDNSBLPanel(w, r, cl.UserID, okNotice("dnsblMon.providerSaved"))
}

func (s *Server) handleUIToggleDNSBLProvider(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.renderDNSBLPanel(w, r, cl.UserID, errorNotice("dnsblMon.invalidProvider"))
		return
	}
	cur, found, err := s.dir.GetDNSBLProvider(id)
	if err != nil || !found {
		s.renderDNSBLPanel(w, r, cl.UserID, errorNotice("dnsblMon.invalidProvider"))
		return
	}
	cur.Enabled = r.PostFormValue("enabled") == "1"
	if _, err := s.dir.UpdateDNSBLProvider(cur); err != nil {
		s.renderDNSBLPanel(w, r, cl.UserID, s.failNotice("dnsblMon.providerSaveFailed", err))
		return
	}
	s.renderDNSBLPanel(w, r, cl.UserID, okNotice("dnsblMon.providerSaved"))
}

func (s *Server) handleUIUpdateDNSBLProviderKey(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.renderDNSBLPanel(w, r, cl.UserID, errorNotice("dnsblMon.invalidProvider"))
		return
	}
	cur, found, err := s.dir.GetDNSBLProvider(id)
	if err != nil || !found {
		s.renderDNSBLPanel(w, r, cl.UserID, errorNotice("dnsblMon.invalidProvider"))
		return
	}
	cur.QueryKey = resolveSecretFormField(r, "query_key", "clear_query_key", cur.QueryKey)
	if _, err := s.dir.UpdateDNSBLProvider(cur); err != nil {
		s.renderDNSBLPanel(w, r, cl.UserID, s.failNotice("dnsblMon.providerSaveFailed", err))
		return
	}
	s.renderDNSBLPanel(w, r, cl.UserID, okNotice("dnsblMon.providerSaved"))
}

func (s *Server) handleUIDeleteDNSBLProvider(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.renderDNSBLPanel(w, r, cl.UserID, errorNotice("dnsblMon.invalidProvider"))
		return
	}
	deleted, err := s.dir.DeleteDNSBLProvider(id)
	if err != nil || !deleted {
		s.renderDNSBLPanel(w, r, cl.UserID, s.failNotice("dnsblMon.providerDeleteFailed", err))
		return
	}
	s.renderDNSBLPanel(w, r, cl.UserID, okNotice("dnsblMon.providerDeleted"))
}

func (s *Server) handleUIDNSBLRunDetail(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapPage(s.canReadQueue, w, r)
	if !ok || cl.Login == "" {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.render(w, r, "dnsbl-run-detail", map[string]any{"Error": "dnsblMon.runNotFound"})
		return
	}
	run, found, err := s.dir.GetDNSBLCheckRun(id)
	if err != nil || !found {
		s.render(w, r, "dnsbl-run-detail", map[string]any{"Error": "dnsblMon.runNotFound"})
		return
	}
	s.render(w, r, "dnsbl-run-detail", map[string]any{"Run": run})
}

func (s *Server) handleUICheckEgressDNSBL(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canOperateQueue, w, r)
	if !ok || cl.Login == "" {
		return
	}
	ipID, err := strconv.ParseInt(r.PathValue("ipID"), 10, 64)
	if err != nil || ipID <= 0 {
		http.Error(w, "invalid egress IP id", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	st, _, err := s.CheckSingleEgressDNSBL(ctx, ipID, cl.Login)
	if err != nil {
		http.Error(w, "egress DNSBL check failed", http.StatusBadRequest)
		return
	}
	s.render(w, r, "egress-dnsbl-result", map[string]any{"Status": st})
}
