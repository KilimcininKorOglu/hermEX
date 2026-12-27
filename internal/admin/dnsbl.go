package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/antispam"
	"hermex/internal/directory"
	"hermex/internal/dnsblmon"
	"hermex/internal/logging"
	"hermex/internal/observability"
)

type dnsblSettingsInput struct {
	Enabled              *bool    `json:"enabled"`
	IntervalMinutes      *int     `json:"interval_minutes"`
	DNSTimeoutSec        *int     `json:"dns_timeout_sec"`
	VerifyRFC5782        *bool    `json:"verify_rfc5782"`
	IncludeServerIPs     *bool    `json:"include_server_ips"`
	ExtraIPs             []string `json:"extra_ips"`
	AutoPauseEnabled     *bool    `json:"auto_pause_enabled"`
	AutoPauseMinHits     *int     `json:"auto_pause_min_hits"`
	PreventPauseLastIP   *bool    `json:"prevent_pause_last_ip"`
	AutoResumeOnDelist   *bool    `json:"auto_resume_on_delist"`
	NotifyOnDelist       *bool    `json:"notify_on_delist"`
	AlertTargetIDs       []int64  `json:"alert_target_ids"`
	HistoryRetentionDays *int     `json:"history_retention_days"`
}

type dnsblProviderInput struct {
	Zone          string   `json:"zone"`
	Name          string   `json:"name"`
	InfoURL       string   `json:"info_url"`
	Enabled       *bool    `json:"enabled"`
	Weight        *int     `json:"weight"`
	IPv6Supported *bool    `json:"ipv6_supported"`
	ExpectedCodes []string `json:"expected_codes"`
	QueryKey      string   `json:"query_key"`
}

type dnsblProviderUpdateInput struct {
	Zone          *string  `json:"zone"`
	Name          *string  `json:"name"`
	InfoURL       *string  `json:"info_url"`
	Enabled       *bool    `json:"enabled"`
	Weight        *int     `json:"weight"`
	IPv6Supported *bool    `json:"ipv6_supported"`
	ExpectedCodes []string `json:"expected_codes"`
	QueryKey      *string  `json:"query_key"`
	ClearQueryKey *bool    `json:"clear_query_key"`
}

type dnsblSweepInput struct {
	TargetIP  string `json:"target_ip"`
	AutoPause *bool  `json:"auto_pause"`
}

func (s *Server) registerDNSBLRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/dnsbl/settings", s.protect(s.requireSystem(s.handleGetDNSBLSettings)))
	mux.Handle("PUT /admin/dnsbl/settings", s.protect(s.requireSystem(s.handleSetDNSBLSettings)))
	mux.Handle("GET /admin/dnsbl/providers", s.protect(s.requireMethodCap(s.canReadQueue, s.isSystemAdmin, s.handleListDNSBLProviders)))
	mux.Handle("POST /admin/dnsbl/providers", s.protect(s.requireSystem(s.handleCreateDNSBLProvider)))
	mux.Handle("PUT /admin/dnsbl/providers/{id}", s.protect(s.requireSystem(s.handleUpdateDNSBLProvider)))
	mux.Handle("DELETE /admin/dnsbl/providers/{id}", s.protect(s.requireSystem(s.handleDeleteDNSBLProvider)))
	mux.Handle("GET /admin/dnsbl/status", s.protect(s.requireMethodCap(s.canReadQueue, s.canReadQueue, s.handleListDNSBLStatus)))
	mux.Handle("POST /admin/dnsbl/sweep", s.protect(s.requireMethodCap(s.canReadQueue, s.canOperateQueue, s.handleRunDNSBLSweep)))
	mux.Handle("GET /admin/dnsbl/runs", s.protect(s.requireMethodCap(s.canReadQueue, s.canReadQueue, s.handleListDNSBLRuns)))
	mux.Handle("GET /admin/dnsbl/runs/{id}", s.protect(s.requireMethodCap(s.canReadQueue, s.canReadQueue, s.handleGetDNSBLRun)))
	mux.Handle("POST /admin/egress-ips/{ipID}/check-dnsbl", s.protect(s.requireMethodCap(s.canReadQueue, s.canOperateQueue, s.handleCheckEgressDNSBL)))

	mux.HandleFunc("GET /admin/ui/dnsbl-reputation", s.handleUIDNSBLPage)
	mux.HandleFunc("POST /admin/ui/dnsbl-reputation/settings", s.handleUISaveDNSBLSettings)
	mux.HandleFunc("POST /admin/ui/dnsbl-reputation/sweep", s.handleUIRunDNSBLSweep)
	mux.HandleFunc("POST /admin/ui/dnsbl-reputation/providers", s.handleUICreateDNSBLProvider)
	mux.HandleFunc("POST /admin/ui/dnsbl-reputation/providers/{id}/toggle", s.handleUIToggleDNSBLProvider)
	mux.HandleFunc("POST /admin/ui/dnsbl-reputation/providers/{id}/key", s.handleUIUpdateDNSBLProviderKey)
	mux.HandleFunc("POST /admin/ui/dnsbl-reputation/providers/{id}/delete", s.handleUIDeleteDNSBLProvider)
	mux.HandleFunc("GET /admin/ui/dnsbl-reputation/runs/{id}", s.handleUIDNSBLRunDetail)
	mux.HandleFunc("POST /admin/ui/egress-ips/{ipID}/check-dnsbl", s.handleUICheckEgressDNSBL)
}

func (s *Server) handleGetDNSBLSettings(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.dir.GetDNSBLMonitorSettings()
	if err != nil {
		s.fail(w, "could not read DNSBL settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, cfg)
}

func (s *Server) handleSetDNSBLSettings(w http.ResponseWriter, r *http.Request) {
	var in dnsblSettingsInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	cur, err := s.dir.GetDNSBLMonitorSettings()
	if err != nil {
		s.fail(w, "could not read DNSBL settings", err, http.StatusInternalServerError)
		return
	}
	next := mergeDNSBLSettings(cur, in)
	if err := s.dir.SetDNSBLMonitorSettings(next); err != nil {
		s.fail(w, "could not save DNSBL settings", err, http.StatusBadRequest)
		return
	}
	saved, err := s.dir.GetDNSBLMonitorSettings()
	if err != nil {
		s.fail(w, "could not reload DNSBL settings", err, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "egress", Action: "dnsbl_settings.update", TargetType: "dnsbl_settings", Target: "global",
	})
	writeJSON(w, saved)
}

func mergeDNSBLSettings(cur directory.DNSBLMonitorSettings, in dnsblSettingsInput) directory.DNSBLMonitorSettings {
	next := cur
	next.Enabled = pickBool(in.Enabled, cur.Enabled)
	next.VerifyRFC5782 = pickBool(in.VerifyRFC5782, cur.VerifyRFC5782)
	next.IncludeServerIPs = pickBool(in.IncludeServerIPs, cur.IncludeServerIPs)
	next.AutoPauseEnabled = pickBool(in.AutoPauseEnabled, cur.AutoPauseEnabled)
	next.PreventPauseLastIP = pickBool(in.PreventPauseLastIP, cur.PreventPauseLastIP)
	next.AutoResumeOnDelist = pickBool(in.AutoResumeOnDelist, cur.AutoResumeOnDelist)
	next.NotifyOnDelist = pickBool(in.NotifyOnDelist, cur.NotifyOnDelist)
	if in.IntervalMinutes != nil {
		next.IntervalMinutes = *in.IntervalMinutes
	}
	if in.DNSTimeoutSec != nil {
		next.DNSTimeoutSec = *in.DNSTimeoutSec
	}
	if in.AutoPauseMinHits != nil {
		next.AutoPauseMinHits = *in.AutoPauseMinHits
	}
	if in.HistoryRetentionDays != nil {
		next.HistoryRetentionDays = *in.HistoryRetentionDays
	}
	if in.ExtraIPs != nil {
		next.ExtraIPs = in.ExtraIPs
	}
	if in.AlertTargetIDs != nil {
		next.AlertTargetIDs = in.AlertTargetIDs
	}
	return next
}

func (s *Server) handleListDNSBLProviders(w http.ResponseWriter, r *http.Request) {
	list, err := s.dir.ListDNSBLProviders()
	if err != nil {
		s.fail(w, "could not list DNSBL providers", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, list)
}

func (s *Server) handleCreateDNSBLProvider(w http.ResponseWriter, r *http.Request) {
	var in dnsblProviderInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	p := directory.DNSBLProvider{
		Zone:          in.Zone,
		Name:          in.Name,
		InfoURL:       in.InfoURL,
		Enabled:       boolOrDefault(in.Enabled, true),
		Weight:        intOrDefault(in.Weight, 100),
		IPv6Supported: boolOrDefault(in.IPv6Supported, true),
		ExpectedCodes: in.ExpectedCodes,
		QueryKey:      in.QueryKey,
	}
	id, err := s.dir.CreateDNSBLProvider(p)
	if err != nil {
		s.fail(w, "could not create DNSBL provider", err, http.StatusBadRequest)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "egress", Action: "dnsbl_provider.create", TargetType: "dnsbl_provider", Target: p.Zone,
	})
	writeJSONStatus(w, http.StatusCreated, map[string]int64{"id": id})
}

func (s *Server) handleUpdateDNSBLProvider(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID64(w, r, "id", "DNSBL provider")
	if !ok {
		return
	}
	cur, found, err := s.dir.GetDNSBLProvider(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no such DNSBL provider", http.StatusNotFound)
		return
	}
	var in dnsblProviderUpdateInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	upd := mergeDNSBLProviderUpdate(cur, in)
	if _, err := s.dir.UpdateDNSBLProvider(upd); err != nil {
		s.fail(w, "could not update DNSBL provider", err, http.StatusBadRequest)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "egress", Action: "dnsbl_provider.update", TargetType: "dnsbl_provider", Target: upd.Zone,
	})
	w.WriteHeader(http.StatusNoContent)
}

func mergeDNSBLProviderUpdate(cur directory.DNSBLProvider, in dnsblProviderUpdateInput) directory.DNSBLProvider {
	upd := cur
	upd.Zone = orKeep(in.Zone, cur.Zone)
	upd.Name = orKeep(in.Name, cur.Name)
	upd.InfoURL = orKeep(in.InfoURL, cur.InfoURL)
	upd.Enabled = orKeep(in.Enabled, cur.Enabled)
	upd.Weight = orKeep(in.Weight, cur.Weight)
	upd.IPv6Supported = orKeep(in.IPv6Supported, cur.IPv6Supported)
	if in.ExpectedCodes != nil {
		upd.ExpectedCodes = in.ExpectedCodes
	}
	if in.ClearQueryKey != nil && *in.ClearQueryKey {
		upd.QueryKey = ""
	} else if in.QueryKey != nil && strings.TrimSpace(*in.QueryKey) != "" {
		upd.QueryKey = strings.TrimSpace(*in.QueryKey)
	}
	return upd
}

func (s *Server) handleDeleteDNSBLProvider(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID64(w, r, "id", "DNSBL provider")
	if !ok {
		return
	}
	deleted, err := s.dir.DeleteDNSBLProvider(id)
	if err != nil {
		s.fail(w, "could not delete DNSBL provider", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "no such DNSBL provider", http.StatusNotFound)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "egress", Action: "dnsbl_provider.delete", TargetType: "dnsbl_provider", Target: strconv.FormatInt(id, 10),
	})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListDNSBLStatus(w http.ResponseWriter, r *http.Request) {
	statuses, err := s.dir.ListDNSBLIPStatuses()
	if err != nil {
		s.fail(w, "could not list DNSBL statuses", err, http.StatusInternalServerError)
		return
	}
	stats, err := s.dir.GetDNSBLMonitorStats()
	if err != nil {
		s.fail(w, "could not read DNSBL stats", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"stats": stats, "statuses": statuses})
}

func (s *Server) handleRunDNSBLSweep(w http.ResponseWriter, r *http.Request) {
	var in dnsblSweepInput
	if r.ContentLength != 0 {
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	run, err := s.RunDNSBLSweep(ctx, "manual", strings.TrimSpace(in.TargetIP), boolOrDefault(in.AutoPause, true), claimsOf(r).Login)
	if err != nil {
		s.fail(w, "DNSBL sweep failed", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, run)
}

func (s *Server) handleListDNSBLRuns(w http.ResponseWriter, r *http.Request) {
	limit := 30
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 || v > 200 {
			http.Error(w, "invalid limit", http.StatusBadRequest)
			return
		}
		limit = v
	}
	runs, err := s.dir.ListDNSBLCheckRuns(limit)
	if err != nil {
		s.fail(w, "could not list DNSBL runs", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, runs)
}

func (s *Server) handleGetDNSBLRun(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID64(w, r, "id", "DNSBL run")
	if !ok {
		return
	}
	run, found, err := s.dir.GetDNSBLCheckRun(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no such DNSBL run", http.StatusNotFound)
		return
	}
	writeJSON(w, run)
}

func (s *Server) handleCheckEgressDNSBL(w http.ResponseWriter, r *http.Request) {
	ipID, ok := pathID64(w, r, "ipID", "egress IP")
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	st, run, err := s.CheckSingleEgressDNSBL(ctx, ipID, claimsOf(r).Login)
	if err != nil {
		s.fail(w, "egress DNSBL check failed", err, http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]any{"status": st, "run": run})
}

// CheckSingleEgressDNSBL scans one egress IP record and returns its updated status snapshot.
func (s *Server) CheckSingleEgressDNSBL(ctx context.Context, ipID int64, actor string) (directory.DNSBLIPStatus, directory.DNSBLCheckRun, error) {
	item, found, err := s.dir.GetEgressIP(ipID)
	if err != nil {
		return directory.DNSBLIPStatus{}, directory.DNSBLCheckRun{}, err
	}
	if !found {
		return directory.DNSBLIPStatus{}, directory.DNSBLCheckRun{}, errors.New("no such egress IP")
	}
	run, err := s.RunDNSBLSweep(ctx, "manual", item.IP, true, actor)
	if err != nil {
		return directory.DNSBLIPStatus{}, directory.DNSBLCheckRun{}, err
	}
	st, ok, err := s.dir.GetDNSBLIPStatus(item.IP)
	if err != nil || !ok {
		return directory.DNSBLIPStatus{IP: item.IP, Status: directory.DNSBLIPStatusUnknown}, run, err
	}
	return st, run, nil
}

type dnsblSweepState struct {
	cfg               directory.DNSBLMonitorSettings
	providers         []directory.DNSBLProvider
	healthMap         map[string]dnsblmon.ProviderHealth
	egressIPs         []directory.EgressIP
	alertTargets      []directory.AlertTarget
	abuseIPDBKey      string
	abuseIPDBMinScore int
	allowAutoPause    bool
	actor             string
	now               int64
}

// RunDNSBLSweep discovers monitored IPs, verifies provider health, queries DNSBLs,
// applies auto-pause/auto-resume policies, emits webhooks, and sends alerts.
func (s *Server) RunDNSBLSweep(ctx context.Context, trigger, targetIP string, allowAutoPause bool, actor string) (directory.DNSBLCheckRun, error) {
	started := time.Now().UTC().Unix()
	st, targets, err := s.prepareDNSBLSweep(ctx, targetIP, allowAutoPause, actor, started)
	if err != nil {
		return directory.DNSBLCheckRun{}, err
	}
	run := directory.DNSBLCheckRun{
		TriggerType:        trigger,
		Actor:              actor,
		TargetIP:           strings.TrimSpace(targetIP),
		ProvidersChecked:   countEnabledDNSBLProviders(st.providers),
		ProvidersUnhealthy: countUnhealthyDNSBLHealth(st.healthMap),
		StartedAt:          started,
	}
	results := s.executeDNSBLTargets(ctx, &st, targets, &run)
	return s.finalizeDNSBLRun(&st, run, results, targetIP == "")
}

func (s *Server) prepareDNSBLSweep(ctx context.Context, targetIP string, allowAutoPause bool, actor string, now int64) (dnsblSweepState, []dnsblmon.Target, error) {
	cfg, err := s.dir.GetDNSBLMonitorSettings()
	if err != nil {
		return dnsblSweepState{}, nil, err
	}
	providers, err := s.dir.ListDNSBLProviders()
	if err != nil {
		return dnsblSweepState{}, nil, err
	}
	var abuseKey string
	var abuseMin int
	if as, found, aErr := s.dir.GetAntispamSettings(); aErr == nil && found {
		applyFallbackDQSKey(providers, as.SpamhausDQSKey)
		abuseKey = as.AbuseIPDBAPIKey
		abuseMin = as.AbuseIPDBMinScore
	}
	egressIPs, err := s.dir.ListAllEgressIPs()
	if err != nil {
		return dnsblSweepState{}, nil, err
	}
	servers, err := s.dir.ListServers()
	if err != nil {
		return dnsblSweepState{}, nil, err
	}
	targets := s.resolveDNSBLTargets(ctx, cfg, egressIPs, servers, targetIP)
	healthMap := s.probeDNSBLProviders(ctx, cfg, providers)
	alertTargets := s.selectDNSBLAlertTargets(cfg.AlertTargetIDs)
	return dnsblSweepState{
		cfg: cfg, providers: providers, healthMap: healthMap,
		egressIPs: egressIPs, alertTargets: alertTargets,
		abuseIPDBKey: abuseKey, abuseIPDBMinScore: abuseMin,
		allowAutoPause: allowAutoPause, actor: actor, now: now,
	}, targets, nil
}

func applyFallbackDQSKey(providers []directory.DNSBLProvider, dqsKey string) {
	if strings.TrimSpace(dqsKey) == "" {
		return
	}
	for i := range providers {
		if providers[i].QueryKey != "" {
			continue
		}
		low := strings.ToLower(strings.TrimSpace(providers[i].Zone))
		if strings.HasSuffix(low, ".dq.spamhaus.net") || strings.Contains(low, "{key}") {
			providers[i].QueryKey = dqsKey
		}
	}
}

func (s *Server) resolveDNSBLTargets(ctx context.Context, cfg directory.DNSBLMonitorSettings, egressIPs []directory.EgressIP, servers []directory.Server, targetIP string) []dnsblmon.Target {
	cleanTarget := strings.TrimSpace(targetIP)
	if cleanTarget != "" {
		return filterSingleDNSBLTarget(dnsblmon.DiscoverTargets(ctx, s.resolver, egressIPs, servers, s.paths.ServerHostname(), false, []string{cleanTarget}), cleanTarget)
	}
	return dnsblmon.DiscoverTargets(ctx, s.resolver, egressIPs, servers, s.paths.ServerHostname(), cfg.IncludeServerIPs, cfg.ExtraIPs)
}

func filterSingleDNSBLTarget(all []dnsblmon.Target, targetIP string) []dnsblmon.Target {
	for i := range all {
		if all[i].IP == targetIP {
			return []dnsblmon.Target{all[i]}
		}
	}
	return []dnsblmon.Target{{IP: targetIP, Sources: []string{"manual"}, EgressIPIDs: []int64{}, PoolIDs: []int64{}}}
}

func (s *Server) probeDNSBLProviders(ctx context.Context, cfg directory.DNSBLMonitorSettings, providers []directory.DNSBLProvider) map[string]dnsblmon.ProviderHealth {
	out := map[string]dnsblmon.ProviderHealth{}
	if !cfg.VerifyRFC5782 {
		return out
	}
	timeout := time.Duration(cfg.DNSTimeoutSec) * time.Second
	for i := range providers {
		p := providers[i]
		if !p.Enabled {
			continue
		}
		h := dnsblmon.CheckProviderHealth(ctx, s.resolver, p, timeout)
		out[p.Zone] = h
		if err := s.dir.UpdateDNSBLProviderHealth(p.ID, h.Health, h.Detail, h.CheckedAt); err != nil && s.logger != nil {
			s.logger.Warn(logging.Admin, "dnsbl.provider_health_save_failed", logging.Fields{"zone": p.Zone, "err": err.Error()})
		}
	}
	return out
}

func (s *Server) executeDNSBLTargets(ctx context.Context, st *dnsblSweepState, targets []dnsblmon.Target, run *directory.DNSBLCheckRun) []dnsblmon.IPCheckResult {
	timeout := time.Duration(st.cfg.DNSTimeoutSec) * time.Second
	apiTimeout := min(timeout, 10*time.Second)
	results := make([]dnsblmon.IPCheckResult, 0, len(targets))
	for i := range targets {
		res := dnsblmon.CheckIPAgainstProviders(ctx, s.resolver, targets[i], st.providers, st.healthMap, timeout)
		if st.abuseIPDBKey != "" {
			mergeAbuseIPDBResult(ctx, &res, st.abuseIPDBKey, st.abuseIPDBMinScore, apiTimeout)
		}
		results = append(results, res)
		run.IPsChecked++
		s.applyDNSBLResult(ctx, st, res, run)
	}
	return results
}

func mergeAbuseIPDBResult(ctx context.Context, res *dnsblmon.IPCheckResult, apiKey string, minScore int, timeout time.Duration) {
	hit, errMsg := dnsblmon.CheckIPAbuseIPDB(ctx, antispam.DefaultAbuseIPDBClient, res.IP, apiKey, minScore, timeout)
	if errMsg != "" {
		res.Errors = append(res.Errors, errMsg)
		return
	}
	if hit != nil {
		res.Hits = append(res.Hits, *hit)
		res.Status = directory.DNSBLIPStatusListed
	}
}

func (s *Server) applyDNSBLResult(ctx context.Context, st *dnsblSweepState, res dnsblmon.IPCheckResult, run *directory.DNSBLCheckRun) {
	prev, hadPrev, err := s.dir.GetDNSBLIPStatus(res.IP)
	if err != nil {
		hadPrev = false
	}
	next := buildNextDNSBLStatus(prev, hadPrev, res, st.now)
	switch res.Status {
	case directory.DNSBLIPStatusListed:
		run.IPsListed++
		s.handleDNSBLListed(ctx, st, prev, hadPrev, &next, res, run)
	case directory.DNSBLIPStatusClean:
		if hadPrev && prev.Status == directory.DNSBLIPStatusListed {
			s.handleDNSBLDelisted(ctx, st, &next, res, run)
		}
	}
	if uErr := s.dir.UpsertDNSBLIPStatus(next); uErr != nil && s.logger != nil {
		s.logger.Warn(logging.Admin, "dnsbl.status_save_failed", logging.Fields{"ip": res.IP, "err": uErr.Error()})
	}
}

func buildNextDNSBLStatus(prev directory.DNSBLIPStatus, hadPrev bool, res dnsblmon.IPCheckResult, now int64) directory.DNSBLIPStatus {
	next := directory.DNSBLIPStatus{
		IP:            res.IP,
		Sources:       res.Sources,
		EgressIPIDs:   res.EgressIPIDs,
		Status:        res.Status,
		HitCount:      len(res.Hits),
		ListedZones:   res.Hits,
		LastCheckedAt: now,
	}
	if hadPrev {
		next.FirstListedAt = prev.FirstListedAt
		next.LastListedAt = prev.LastListedAt
		next.LastCleanAt = prev.LastCleanAt
		next.AutoPaused = prev.AutoPaused
	}
	switch res.Status {
	case directory.DNSBLIPStatusListed:
		if next.FirstListedAt == 0 {
			next.FirstListedAt = now
		}
		next.LastListedAt = now
	case directory.DNSBLIPStatusClean:
		next.LastCleanAt = now
		next.PauseSkippedReason = ""
	}
	return next
}

func (s *Server) handleDNSBLListed(ctx context.Context, st *dnsblSweepState, prev directory.DNSBLIPStatus, hadPrev bool, next *directory.DNSBLIPStatus, res dnsblmon.IPCheckResult, run *directory.DNSBLCheckRun) {
	zones := joinDNSBLZoneNames(res.Hits)
	newlyListed := !hadPrev || prev.Status != directory.DNSBLIPStatusListed
	if newlyListed {
		s.emitDNSBLWebhook(directory.WebhookEventEgressDNSBLListed, st.actor, map[string]any{
			"ip": res.IP, "zones": zones, "hit_count": len(res.Hits),
		})
		s.dispatchDNSBLAlert(ctx, st, "firing", "critical", "dnsbl_ip_listed", fmt.Sprintf("IP %s listed on %s", res.IP, zones), float64(len(res.Hits)))
	}
	if !st.allowAutoPause || !st.cfg.AutoPauseEnabled || len(res.Hits) < st.cfg.AutoPauseMinHits {
		return
	}
	s.tryAutoPauseEgressIPs(ctx, st, next, res, zones, run)
}

func (s *Server) tryAutoPauseEgressIPs(ctx context.Context, st *dnsblSweepState, next *directory.DNSBLIPStatus, res dnsblmon.IPCheckResult, zones string, run *directory.DNSBLCheckRun) {
	reason := truncateReason(directory.DNSBLPauseReasonPrefix + " " + zones)
	for i := range st.egressIPs {
		eip := &st.egressIPs[i]
		if eip.IP != res.IP || !eip.Enabled || eip.Paused {
			continue
		}
		if st.cfg.PreventPauseLastIP && countOtherActivePoolIPs(st.egressIPs, eip.PoolID, eip.ID) == 0 {
			msg := fmt.Sprintf("skipped auto-pause for %s: last active IP in pool %d", eip.IP, eip.PoolID)
			next.PauseSkippedReason = msg
			s.dispatchDNSBLAlert(ctx, st, "firing", "critical", "dnsbl_last_ip_protected", msg, 1)
			continue
		}
		if _, err := s.dir.SetEgressIPPaused(eip.ID, true, reason); err != nil {
			continue
		}
		eip.Paused = true
		eip.PauseReason = reason
		next.AutoPaused = true
		run.IPsAutoPaused++
		s.emitDNSBLWebhook(directory.WebhookEventEgressDNSBLAutoPaused, st.actor, map[string]any{
			"ip": eip.IP, "egress_ip_id": eip.ID, "pool_id": eip.PoolID, "zones": zones,
		})
		s.dispatchDNSBLAlert(ctx, st, "firing", "critical", "dnsbl_ip_auto_paused", fmt.Sprintf("Auto-paused egress IP %s (%s)", eip.IP, zones), 1)
	}
}

func (s *Server) handleDNSBLDelisted(ctx context.Context, st *dnsblSweepState, next *directory.DNSBLIPStatus, res dnsblmon.IPCheckResult, run *directory.DNSBLCheckRun) {
	if st.cfg.AutoResumeOnDelist {
		for i := range st.egressIPs {
			eip := &st.egressIPs[i]
			if eip.IP != res.IP || !eip.Paused || !strings.HasPrefix(eip.PauseReason, directory.DNSBLPauseReasonPrefix) {
				continue
			}
			if _, err := s.dir.SetEgressIPPaused(eip.ID, false, ""); err != nil {
				continue
			}
			eip.Paused = false
			eip.PauseReason = ""
			next.AutoPaused = false
			run.IPsAutoResumed++
			s.emitDNSBLWebhook(directory.WebhookEventEgressDNSBLAutoResumed, st.actor, map[string]any{
				"ip": eip.IP, "egress_ip_id": eip.ID, "pool_id": eip.PoolID,
			})
		}
	}
	if st.cfg.NotifyOnDelist {
		s.emitDNSBLWebhook(directory.WebhookEventEgressDNSBLDelisted, st.actor, map[string]any{"ip": res.IP})
		s.dispatchDNSBLAlert(ctx, st, "resolved", "info", "dnsbl_ip_delisted", fmt.Sprintf("IP %s is no longer listed on monitored DNSBLs", res.IP), 0)
	}
}

func (s *Server) finalizeDNSBLRun(st *dnsblSweepState, run directory.DNSBLCheckRun, results []dnsblmon.IPCheckResult, updateLastSweep bool) (directory.DNSBLCheckRun, error) {
	run.FinishedAt = time.Now().UTC().Unix()
	run.Status = classifyDNSBLRunStatus(run)
	run.Summary = fmt.Sprintf("checked %d IP(s), %d listed, %d auto-paused, %d auto-resumed, %d unhealthy zone(s)",
		run.IPsChecked, run.IPsListed, run.IPsAutoPaused, run.IPsAutoResumed, run.ProvidersUnhealthy)
	raw, err := json.Marshal(results)
	if err != nil {
		run.ResultsJSON = "[]"
	} else {
		run.ResultsJSON = string(raw)
	}
	id, err := s.dir.InsertDNSBLCheckRun(run)
	if err != nil {
		return directory.DNSBLCheckRun{}, err
	}
	run.ID = id
	if updateLastSweep {
		if uErr := s.dir.UpdateDNSBLMonitorLastSweep(run.FinishedAt); uErr != nil && s.logger != nil {
			s.logger.Warn(logging.Admin, "dnsbl.last_sweep_update_failed", logging.Fields{"err": uErr.Error()})
		}
	}
	if stats, sErr := s.dir.GetDNSBLMonitorStats(); sErr == nil {
		observability.SetDNSBLGauges(stats.ListedIPs, stats.AutoPausedIPs)
	}
	observability.RecordDNSBLCheck(run.TriggerType, run.Status)
	return run, nil
}

func classifyDNSBLRunStatus(run directory.DNSBLCheckRun) string {
	if run.IPsAutoPaused > 0 {
		return directory.DNSBLRunStatusPaused
	}
	if run.IPsListed > 0 {
		return directory.DNSBLRunStatusListed
	}
	if run.ProvidersUnhealthy > 0 {
		return directory.DNSBLRunStatusPartial
	}
	return directory.DNSBLRunStatusClean
}

func (s *Server) selectDNSBLAlertTargets(targetIDs []int64) []directory.AlertTarget {
	all, err := s.dir.ListAlertTargets()
	if err != nil || len(all) == 0 {
		return nil
	}
	allow := map[int64]bool{}
	for i := range targetIDs {
		allow[targetIDs[i]] = true
	}
	var out []directory.AlertTarget
	for i := range all {
		t := all[i]
		if !t.Enabled {
			continue
		}
		if len(allow) > 0 && !allow[t.ID] {
			continue
		}
		out = append(out, t)
	}
	return out
}

func (s *Server) dispatchDNSBLAlert(ctx context.Context, st *dnsblSweepState, status, severity, ruleName, summary string, val float64) {
	payload := observability.AlertPayload{
		Event:      "dnsbl." + status,
		Status:     status,
		RuleID:     0,
		RuleName:   ruleName,
		Metric:     observability.MetricDNSBLListedIPs,
		Operator:   "gte",
		Value:      val,
		Threshold:  float64(st.cfg.AutoPauseMinHits),
		Severity:   severity,
		Summary:    summary,
		OccurredAt: st.now,
		NodeID:     s.nodeID,
	}
	for i := range st.alertTargets {
		t := st.alertTargets[i]
		dErr := observability.DispatchTarget(ctx, t, payload, s.alertMail)
		ev := directory.AlertEvent{
			RuleID: 0, RuleName: ruleName, Metric: observability.MetricDNSBLListedIPs,
			Severity: severity, Status: status, Value: val, Threshold: float64(st.cfg.AutoPauseMinHits),
			Summary: summary, TargetID: t.ID, TargetName: t.Name, DeliveryOK: dErr == nil, OccurredAt: st.now,
		}
		if dErr != nil {
			ev.DeliveryError = dErr.Error()
		}
		if _, iErr := s.dir.InsertAlertEvent(ev); iErr != nil && s.logger != nil {
			s.logger.Warn(logging.Admin, "dnsbl.alert_event_insert_failed", logging.Fields{"target": t.Name, "err": iErr.Error()})
		}
	}
}

func (s *Server) emitDNSBLWebhook(eventType, actor string, data map[string]any) {
	if _, err := s.dir.EnqueueWebhookEvent(directory.WebhookEvent{
		EventType:  eventType,
		Actor:      actor,
		Data:       data,
		OccurredAt: time.Now().UTC().UnixMilli(),
	}); err != nil && s.logger != nil {
		s.logger.Warn(logging.Admin, "dnsbl.webhook_enqueue_failed", logging.Fields{"event": eventType, "err": err.Error()})
	}
}

func countOtherActivePoolIPs(all []directory.EgressIP, poolID, selfID int64) int {
	cnt := 0
	for i := range all {
		if all[i].PoolID == poolID && all[i].ID != selfID && all[i].Enabled && !all[i].Paused {
			cnt++
		}
	}
	return cnt
}

func countEnabledDNSBLProviders(list []directory.DNSBLProvider) int {
	cnt := 0
	for i := range list {
		if list[i].Enabled {
			cnt++
		}
	}
	return cnt
}

func countUnhealthyDNSBLHealth(m map[string]dnsblmon.ProviderHealth) int {
	cnt := 0
	for _, h := range m {
		if h.Health == directory.DNSBLHealthUnhealthy || h.Health == directory.DNSBLHealthQueryBlocked {
			cnt++
		}
	}
	return cnt
}

func truncateReason(s string) string {
	r := []rune(s)
	if len(r) <= 255 {
		return s
	}
	return string(r[:255])
}

func (s *Server) dnsblStatusMap() map[string]directory.DNSBLIPStatus {
	if s.dir == nil {
		return nil
	}
	list, err := s.dir.ListDNSBLIPStatuses()
	if err != nil || len(list) == 0 {
		return nil
	}
	out := make(map[string]directory.DNSBLIPStatus, len(list))
	for i := range list {
		out[list[i].IP] = list[i]
	}
	return out
}

func joinDNSBLZoneNames(hits []directory.DNSBLZoneHit) string {
	names := make([]string, 0, len(hits))
	for i := range hits {
		names = append(names, hits[i].Zone)
	}
	return strings.Join(names, ", ")
}
