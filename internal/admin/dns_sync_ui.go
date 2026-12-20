package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/dnssync"
	"hermex/internal/logging"
)

type dnsSyncGroupChoice struct {
	Key     string
	Label   string
	Checked bool
}

func (s *Server) handleUIDNSSyncPage(w http.ResponseWriter, r *http.Request) {
	if !s.uiRequireSystemPage(w, r) {
		return
	}
	s.render(w, r, "dns_sync.html", s.dnsSyncPageData(r, panelNotice{}))
}

func (s *Server) dnsSyncPageData(r *http.Request, notice panelNotice) map[string]any {
	data := map[string]any{
		"Nav":    "dnssync",
		"CSRF":   csrfCookieValue(r),
		"Notice": notice,
	}
	st, _, err := s.dir.GetDNSSyncSettings()
	if err != nil {
		data["SettingsError"] = s.notice("dnsSync.readFailed", err)
	} else {
		data["Settings"] = st
	}
	policies, pErr := s.dir.ListDomainDNSSyncPolicies()
	if pErr != nil {
		data["PoliciesError"] = s.notice("dnsSync.readFailed", pErr)
	} else {
		data["Policies"] = policies
	}
	runs, rErr := s.dir.ListDNSSyncRuns(directory.DNSSyncRunFilter{Limit: 40})
	if rErr != nil {
		data["RunsError"] = s.notice("dnsSync.readFailed", rErr)
	} else {
		data["Runs"] = runs
	}
	stats, sErr := s.dir.GetDNSSyncStats()
	if sErr == nil {
		data["Stats"] = stats
	}
	return data
}

func (s *Server) handleUISaveDNSSyncSettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	next := directory.DNSSyncSettings{
		Enabled:              r.FormValue("enabled") == "on",
		CheckIntervalMinutes: formInt(r, "check_interval_minutes"),
		DefaultTTLSeconds:    formInt(r, "default_ttl_seconds"),
		RunRetentionDays:     formInt(r, "run_retention_days"),
	}
	if err := s.dir.SetDNSSyncSettings(next); err != nil {
		s.render(w, r, "dns-sync-panel", s.dnsSyncPageData(r, errorNotice(msg("dnsSync.saveFailed", err.Error()))))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "dns_sync.settings.update", logging.Fields{"enabled": next.Enabled})
	s.render(w, r, "dns-sync-panel", s.dnsSyncPageData(r, okNotice("dnsSync.settingsSaved")))
}

func (s *Server) handleUIRunDNSSyncSweep(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	results, err := s.RunDNSSyncSweep(ctx, directory.DNSSyncTriggerSweep, false, cl.Login)
	if err != nil {
		s.render(w, r, "dns-sync-panel", s.dnsSyncPageData(r, s.failNotice("dnsSync.sweepFailed", err)))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "dns_sync.sweep", logging.Fields{"domains": len(results)})
	s.render(w, r, "dns-sync-panel", s.dnsSyncPageData(r, okNotice(msg("dnsSync.sweepDone", strconv.Itoa(len(results))))))
}

func (s *Server) handleUIDNSSyncRunDetail(w http.ResponseWriter, r *http.Request) {
	if !s.uiRequireSystemPage(w, r) {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.render(w, r, "dns-sync-run-detail", map[string]any{"Error": "dnsSync.runNotFound"})
		return
	}
	run, found, err := s.dir.GetDNSSyncRun(id)
	if err != nil || !found {
		s.render(w, r, "dns-sync-run-detail", map[string]any{"Error": "dnsSync.runNotFound"})
		return
	}
	var diffs []dnssync.RecordDiff
	if err := json.Unmarshal([]byte(run.DetailsJSON), &diffs); err != nil {
		diffs = nil
	}
	s.render(w, r, "dns-sync-run-detail", map[string]any{"Run": run, "Diffs": diffs})
}

func (s *Server) addDomainDNSSyncData(data map[string]any, domID int64) {
	pol, found, err := s.dir.GetDomainDNSSyncPolicy(domID)
	if err != nil || !found {
		data["DNSSyncError"] = "dnsSync.readFailed"
		return
	}
	data["DNSSyncPolicy"] = pol
	data["DNSSyncGroups"] = buildDNSSyncGroupChoices(pol.RecordGroups)
	provs, pErr := s.dir.ListACMEDNSProviders()
	if pErr == nil {
		filtered := make([]directory.ACMEDNSProvider, 0, len(provs))
		for i := range provs {
			if provs[i].Provider != directory.ACMEDNSProviderAcmeDNS {
				filtered = append(filtered, provs[i])
			}
		}
		data["DNSSyncProviders"] = filtered
	}
	runs, rErr := s.dir.ListDNSSyncRuns(directory.DNSSyncRunFilter{DomainID: domID, Limit: 5})
	if rErr == nil {
		data["DNSSyncRuns"] = runs
	}
}

func buildDNSSyncGroupChoices(selected []string) []dnsSyncGroupChoice {
	set := make(map[string]bool, len(selected))
	for i := range selected {
		set[strings.ToLower(strings.TrimSpace(selected[i]))] = true
	}
	all := directory.AllDNSSyncGroups()
	out := make([]dnsSyncGroupChoice, 0, len(all))
	for i := range all {
		out = append(out, dnsSyncGroupChoice{
			Key:     all[i],
			Label:   strings.ToUpper(all[i]),
			Checked: set[all[i]],
		})
	}
	return out
}

func (s *Server) domainDNSSyncPanelData(r *http.Request, domID int64, notice panelNotice, plan *dnssync.SyncPlan) map[string]any {
	data := map[string]any{
		"CSRF":          csrfCookieValue(r),
		"Domain":        directory.DomainDetail{ID: domID},
		"DNSSyncNotice": notice,
		"DNSSyncPlan":   plan,
	}
	if dd, found, err := s.dir.GetDomain(domID); err == nil && found {
		data["Domain"] = dd
	}
	s.addDomainDNSSyncData(data, domID)
	return data
}

func (s *Server) handleUISaveDomainDNSSyncPolicy(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	domID, err := strconv.ParseInt(r.PathValue("domainID"), 10, 64)
	if err != nil || domID <= 0 {
		http.Error(w, "invalid domain id", http.StatusBadRequest)
		return
	}
	in := domainDNSSyncInputFromForm(r)
	_, _, sErr := s.saveDomainDNSSyncPolicy(r, domID, cl.Login, in)
	if sErr != nil {
		s.render(w, r, "domain-dns-sync-panel", s.domainDNSSyncPanelData(r, domID, errorNotice(msg("dnsSync.saveFailed", sErr.Error())), nil))
		return
	}
	s.render(w, r, "domain-dns-sync-panel", s.domainDNSSyncPanelData(r, domID, okNotice("dnsSync.policySaved"), nil))
}

func domainDNSSyncInputFromForm(r *http.Request) domainDNSSyncInput {
	zone := strings.TrimSpace(r.FormValue("zone_name"))
	ttl := formInt(r, "ttl_seconds")
	interval := formInt(r, "check_interval_minutes")
	in := domainDNSSyncInput{
		Mode:                 strings.TrimSpace(r.FormValue("mode")),
		ZoneName:             &zone,
		RecordGroups:         r.Form["record_groups"],
		TTLSeconds:           &ttl,
		CheckIntervalMinutes: &interval,
	}
	rawProv := strings.TrimSpace(r.FormValue("provider_id"))
	if rawProv == "" || rawProv == "0" {
		in.ClearProvider = true
	} else if pid, err := strconv.ParseInt(rawProv, 10, 64); err == nil && pid > 0 {
		in.ProviderID = &pid
	}
	return in
}

func (s *Server) handleUIPlanDomainDNSSync(w http.ResponseWriter, r *http.Request) {
	s.handleUIExecuteDomainDNSSync(w, r, true)
}

func (s *Server) handleUIApplyDomainDNSSync(w http.ResponseWriter, r *http.Request) {
	s.handleUIExecuteDomainDNSSync(w, r, false)
}

func (s *Server) handleUIExecuteDomainDNSSync(w http.ResponseWriter, r *http.Request, dryRun bool) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	domID, err := strconv.ParseInt(r.PathValue("domainID"), 10, 64)
	if err != nil || domID <= 0 {
		http.Error(w, "invalid domain id", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	plan, _, execErr := s.ExecuteDomainDNSSync(ctx, domID, dryRun, directory.DNSSyncTriggerManual, cl.Login)
	if execErr != nil {
		s.render(w, r, "domain-dns-sync-panel", s.domainDNSSyncPanelData(r, domID, errorNotice(msg("dnsSync.execFailed", execErr.Error())), &plan))
		return
	}
	noticeKey := "dnsSync.applyDone"
	if dryRun {
		noticeKey = "dnsSync.planDone"
	}
	s.render(w, r, "domain-dns-sync-panel", s.domainDNSSyncPanelData(r, domID, okNotice(noticeKey), &plan))
}
