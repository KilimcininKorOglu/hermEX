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

	"hermex/internal/directory"
	"hermex/internal/dnssync"
	"hermex/internal/logging"
	"hermex/internal/observability"
	"hermex/internal/tlscert/dns01"
)

func (s *Server) registerDNSSyncRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/dns-sync/settings", s.protect(s.requireSystem(s.handleGetDNSSyncSettings)))
	mux.Handle("PUT /admin/dns-sync/settings", s.protect(s.requireSystem(s.handleSetDNSSyncSettings)))
	mux.Handle("GET /admin/dns-sync/policies", s.protect(s.requireSystem(s.handleListDNSSyncPolicies)))
	mux.Handle("GET /admin/dns-sync/domains/{domainID}", s.protect(s.requireSystem(s.handleGetDomainDNSSync)))
	mux.Handle("PUT /admin/dns-sync/domains/{domainID}", s.protect(s.requireSystem(s.handleSetDomainDNSSync)))
	mux.Handle("POST /admin/dns-sync/domains/{domainID}/plan", s.protect(s.requireSystem(s.handlePlanDomainDNSSync)))
	mux.Handle("POST /admin/dns-sync/domains/{domainID}/apply", s.protect(s.requireSystem(s.handleApplyDomainDNSSync)))
	mux.Handle("POST /admin/dns-sync/sweep", s.protect(s.requireSystem(s.handleRunDNSSyncSweep)))
	mux.Handle("GET /admin/dns-sync/runs", s.protect(s.requireSystem(s.handleListDNSSyncRuns)))
	mux.Handle("GET /admin/dns-sync/runs/{id}", s.protect(s.requireSystem(s.handleGetDNSSyncRun)))

	mux.HandleFunc("GET /admin/ui/dns-sync", s.handleUIDNSSyncPage)
	mux.HandleFunc("POST /admin/ui/dns-sync/settings", s.handleUISaveDNSSyncSettings)
	mux.HandleFunc("POST /admin/ui/dns-sync/sweep", s.handleUIRunDNSSyncSweep)
	mux.HandleFunc("GET /admin/ui/dns-sync/runs/{id}", s.handleUIDNSSyncRunDetail)
	mux.HandleFunc("POST /admin/ui/domains/{domainID}/dns-sync/policy", s.handleUISaveDomainDNSSyncPolicy)
	mux.HandleFunc("POST /admin/ui/domains/{domainID}/dns-sync/plan", s.handleUIPlanDomainDNSSync)
	mux.HandleFunc("POST /admin/ui/domains/{domainID}/dns-sync/apply", s.handleUIApplyDomainDNSSync)
}

type dnsSyncSettingsInput struct {
	Enabled              *bool `json:"enabled"`
	CheckIntervalMinutes *int  `json:"check_interval_minutes"`
	DefaultTTLSeconds    *int  `json:"default_ttl_seconds"`
	RunRetentionDays     *int  `json:"run_retention_days"`
}

type domainDNSSyncInput struct {
	Mode                 string   `json:"mode"`
	ProviderID           *int64   `json:"provider_id"`
	ClearProvider        bool     `json:"clear_provider"`
	ZoneName             *string  `json:"zone_name"`
	RecordGroups         []string `json:"record_groups"`
	TTLSeconds           *int     `json:"ttl_seconds"`
	CheckIntervalMinutes *int     `json:"check_interval_minutes"`
}

func (s *Server) handleGetDNSSyncSettings(w http.ResponseWriter, _ *http.Request) {
	st, _, err := s.dir.GetDNSSyncSettings()
	if err != nil {
		s.fail(w, "could not read DNS sync settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, st)
}

func (s *Server) handleSetDNSSyncSettings(w http.ResponseWriter, r *http.Request) {
	var in dnsSyncSettingsInput
	if !readJSON(w, r, &in) {
		return
	}
	cur, _, err := s.dir.GetDNSSyncSettings()
	if err != nil {
		s.fail(w, "could not read DNS sync settings", err, http.StatusInternalServerError)
		return
	}
	next := mergeDNSSyncSettingsInput(cur, in)
	if err := s.dir.SetDNSSyncSettings(next); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	updated, _, err := s.dir.GetDNSSyncSettings()
	if err != nil {
		s.fail(w, "could not reload DNS sync settings", err, http.StatusInternalServerError)
		return
	}
	s.auditAction(r, "dns_sync.settings.update", logging.Fields{
		"enabled":                updated.Enabled,
		"check_interval_minutes": updated.CheckIntervalMinutes,
		"default_ttl_seconds":    updated.DefaultTTLSeconds,
		"run_retention_days":     updated.RunRetentionDays,
	})
	writeJSON(w, updated)
}

func mergeDNSSyncSettingsInput(cur directory.DNSSyncSettings, in dnsSyncSettingsInput) directory.DNSSyncSettings {
	cur.Enabled = pickBool(in.Enabled, cur.Enabled)
	if in.CheckIntervalMinutes != nil {
		cur.CheckIntervalMinutes = *in.CheckIntervalMinutes
	}
	if in.DefaultTTLSeconds != nil {
		cur.DefaultTTLSeconds = *in.DefaultTTLSeconds
	}
	if in.RunRetentionDays != nil {
		cur.RunRetentionDays = *in.RunRetentionDays
	}
	return cur
}

func (s *Server) handleListDNSSyncPolicies(w http.ResponseWriter, _ *http.Request) {
	rows, err := s.dir.ListDomainDNSSyncPolicies()
	if err != nil {
		s.fail(w, "could not list DNS sync policies", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, rows)
}

func (s *Server) handleGetDomainDNSSync(w http.ResponseWriter, r *http.Request) {
	domID, ok := parseIDParam(w, r, "domainID")
	if !ok {
		return
	}
	pol, found, err := s.dir.GetDomainDNSSyncPolicy(domID)
	if err != nil {
		s.fail(w, "could not read domain DNS sync policy", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no such domain", http.StatusNotFound)
		return
	}
	runs, rErr := s.dir.ListDNSSyncRuns(directory.DNSSyncRunFilter{DomainID: domID, Limit: 20})
	if rErr != nil {
		s.fail(w, "could not read domain DNS sync runs", rErr, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"policy": pol, "runs": runs})
}

func (s *Server) handleSetDomainDNSSync(w http.ResponseWriter, r *http.Request) {
	domID, ok := parseIDParam(w, r, "domainID")
	if !ok {
		return
	}
	var in domainDNSSyncInput
	if !readJSON(w, r, &in) {
		return
	}
	updated, status, err := s.saveDomainDNSSyncPolicy(r, domID, claimsOf(r).Login, in)
	if err != nil {
		if status >= 500 {
			s.fail(w, "could not save domain DNS sync policy", err, status)
			return
		}
		http.Error(w, err.Error(), status)
		return
	}
	writeJSON(w, updated)
}

func (s *Server) saveDomainDNSSyncPolicy(r *http.Request, domID int64, actor string, in domainDNSSyncInput) (directory.DomainDNSSyncPolicy, int, error) {
	cur, found, err := s.dir.GetDomainDNSSyncPolicy(domID)
	if err != nil {
		return directory.DomainDNSSyncPolicy{}, http.StatusInternalServerError, err
	}
	if !found {
		return directory.DomainDNSSyncPolicy{}, http.StatusNotFound, errors.New("no such domain")
	}
	next := mergeDomainDNSSyncInput(cur, in)
	ok, err := s.dir.SetDomainDNSSyncPolicy(next)
	if err != nil {
		return directory.DomainDNSSyncPolicy{}, http.StatusBadRequest, err
	}
	if !ok {
		return directory.DomainDNSSyncPolicy{}, http.StatusNotFound, errors.New("no such domain")
	}
	updated, _, gErr := s.dir.GetDomainDNSSyncPolicy(domID)
	if gErr != nil {
		return directory.DomainDNSSyncPolicy{}, http.StatusInternalServerError, gErr
	}
	s.auditSettingChangeReq(r, actor, "dns_sync.policy.update", logging.Fields{
		"domain_id": domID, "domain": updated.DomainName, "mode": updated.Mode, "provider_id": updated.ProviderID,
	})
	return updated, http.StatusOK, nil
}

func mergeDomainDNSSyncInput(cur directory.DomainDNSSyncPolicy, in domainDNSSyncInput) directory.DomainDNSSyncPolicy {
	if strings.TrimSpace(in.Mode) != "" {
		cur.Mode = strings.ToLower(strings.TrimSpace(in.Mode))
	}
	if in.ClearProvider {
		cur.ProviderID = nil
	} else if in.ProviderID != nil {
		if *in.ProviderID <= 0 {
			cur.ProviderID = nil
		} else {
			v := *in.ProviderID
			cur.ProviderID = &v
		}
	}
	if in.ZoneName != nil {
		cur.ZoneName = strings.TrimSpace(*in.ZoneName)
	}
	if in.RecordGroups != nil {
		cur.RecordGroups = in.RecordGroups
	}
	if in.TTLSeconds != nil {
		cur.TTLSeconds = *in.TTLSeconds
	}
	if in.CheckIntervalMinutes != nil {
		cur.CheckIntervalMinutes = *in.CheckIntervalMinutes
	}
	return cur
}

func (s *Server) handlePlanDomainDNSSync(w http.ResponseWriter, r *http.Request) {
	s.handleExecuteDomainDNSSync(w, r, true)
}

func (s *Server) handleApplyDomainDNSSync(w http.ResponseWriter, r *http.Request) {
	s.handleExecuteDomainDNSSync(w, r, false)
}

func (s *Server) handleExecuteDomainDNSSync(w http.ResponseWriter, r *http.Request, dryRun bool) {
	domID, ok := parseIDParam(w, r, "domainID")
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	plan, runID, err := s.ExecuteDomainDNSSync(ctx, domID, dryRun, directory.DNSSyncTriggerManual, claimsOf(r).Login)
	if err != nil {
		status := http.StatusBadRequest
		if strings.Contains(err.Error(), "no such domain") {
			status = http.StatusNotFound
		}
		http.Error(w, err.Error(), status)
		return
	}
	s.auditAction(r, dnsSyncAuditAction(dryRun), logging.Fields{
		"domain_id": domID, "domain": plan.Domain, "run_id": runID, "status": plan.Status,
		"drift_count": plan.DriftCount, "applied_count": plan.AppliedCount, "error_count": plan.ErrorCount,
	})
	writeJSON(w, map[string]any{"run_id": runID, "plan": plan})
}

func dnsSyncAuditAction(dryRun bool) string {
	if dryRun {
		return "dns_sync.plan"
	}
	return "dns_sync.apply"
}

func (s *Server) handleRunDNSSyncSweep(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	results, err := s.RunDNSSyncSweep(ctx, directory.DNSSyncTriggerSweep, false, claimsOf(r).Login)
	if err != nil {
		s.fail(w, "could not run DNS sync sweep", err, http.StatusInternalServerError)
		return
	}
	s.auditAction(r, "dns_sync.sweep", logging.Fields{"domains": len(results)})
	writeJSON(w, map[string]any{"results": results})
}

func (s *Server) handleListDNSSyncRuns(w http.ResponseWriter, r *http.Request) {
	flt, err := parseDNSSyncRunFilter(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	rows, err := s.dir.ListDNSSyncRuns(flt)
	if err != nil {
		s.fail(w, "could not list DNS sync runs", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, rows)
}

func parseDNSSyncRunFilter(r *http.Request) (directory.DNSSyncRunFilter, error) {
	q := r.URL.Query()
	flt := directory.DNSSyncRunFilter{Status: strings.TrimSpace(q.Get("status"))}
	if rawDom := strings.TrimSpace(q.Get("domain_id")); rawDom != "" {
		id, err := strconv.ParseInt(rawDom, 10, 64)
		if err != nil || id <= 0 {
			return flt, errors.New("invalid domain_id")
		}
		flt.DomainID = id
	}
	if rawLim := strings.TrimSpace(q.Get("limit")); rawLim != "" {
		lim, err := strconv.Atoi(rawLim)
		if err != nil || lim <= 0 {
			return flt, errors.New("invalid limit")
		}
		flt.Limit = lim
	}
	return flt, nil
}

func (s *Server) handleGetDNSSyncRun(w http.ResponseWriter, r *http.Request) {
	id, ok := parseIDParam(w, r, "id")
	if !ok {
		return
	}
	run, found, err := s.dir.GetDNSSyncRun(id)
	if err != nil {
		s.fail(w, "could not read DNS sync run", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "run not found", http.StatusNotFound)
		return
	}
	writeJSON(w, run)
}

// ExecuteDomainDNSSync plans or applies prescribed DNS records for one domain and persists run history.
func (s *Server) ExecuteDomainDNSSync(ctx context.Context, domID int64, dryRun bool, trigger, actor string) (dnssync.SyncPlan, int64, error) {
	startedAt := time.Now().UnixMilli()
	dd, found, err := s.dir.GetDomain(domID)
	if err != nil {
		return dnssync.SyncPlan{}, 0, err
	}
	if !found {
		return dnssync.SyncPlan{}, 0, errors.New("no such domain")
	}
	pol, _, err := s.dir.GetDomainDNSSyncPolicy(domID)
	if err != nil {
		return dnssync.SyncPlan{}, 0, err
	}
	globalCfg, _, err := s.dir.GetDNSSyncSettings()
	if err != nil {
		return dnssync.SyncPlan{}, 0, err
	}
	return s.executeResolvedDomainDNSSync(ctx, dd, pol, globalCfg, dryRun, trigger, actor, startedAt)
}

func (s *Server) executeResolvedDomainDNSSync(
	ctx context.Context,
	dd directory.DomainDetail,
	pol directory.DomainDNSSyncPolicy,
	globalCfg directory.DNSSyncSettings,
	dryRun bool,
	trigger, actor string,
	startedAt int64,
) (dnssync.SyncPlan, int64, error) {
	provCfg, prov, err := s.resolveDNSSyncProvider(dd.Name, pol)
	if err != nil {
		runID := s.recordDNSSyncFailure(dd, pol, trigger, dryRun, actor, startedAt, err)
		return dnssync.SyncPlan{Domain: dd.Name, DryRun: dryRun, Status: directory.DNSSyncStatusFailed, ErrorCount: 1, ErrorMessage: err.Error()}, runID, err
	}
	desired, err := s.buildDesiredDNSRecords(dd)
	if err != nil {
		runID := s.recordDNSSyncFailure(dd, pol, trigger, dryRun, actor, startedAt, err)
		return dnssync.SyncPlan{Domain: dd.Name, DryRun: dryRun, Status: directory.DNSSyncStatusFailed, ErrorCount: 1, ErrorMessage: err.Error()}, runID, err
	}
	zone := pol.ZoneName
	if zone == "" {
		zone = dd.Name
	}
	ttl := pol.TTLSeconds
	if ttl <= 0 {
		ttl = globalCfg.DefaultTTLSeconds
	}
	plan, rErr := dnssync.Reconcile(ctx, dnssync.SyncRequest{
		Domain: dd.Name, Zone: zone, Provider: prov, ProviderName: provCfg.Name,
		Groups: pol.RecordGroups, TTLSeconds: ttl, DryRun: dryRun, Desired: desired,
	})
	runID := s.finishDNSSyncRun(dd, pol, provCfg, plan, trigger, dryRun, actor, startedAt, rErr)
	return plan, runID, rErr
}

func (s *Server) resolveDNSSyncProvider(domainName string, pol directory.DomainDNSSyncPolicy) (directory.ACMEDNSProvider, dns01.FullRecordProvider, error) {
	var (
		cfg   directory.ACMEDNSProvider
		found bool
		err   error
	)
	if pol.ProviderID != nil && *pol.ProviderID > 0 {
		cfg, found, err = s.dir.GetACMEDNSProvider(*pol.ProviderID)
	} else {
		cfg, found, err = s.dir.ResolveACMEDNSProviderForName(domainName)
	}
	if err != nil {
		return directory.ACMEDNSProvider{}, nil, err
	}
	if !found {
		return directory.ACMEDNSProvider{}, nil, errors.New("no enabled DNS provider configured for domain")
	}
	if !cfg.Enabled {
		return directory.ACMEDNSProvider{}, nil, fmt.Errorf("DNS provider %q is disabled", cfg.Name)
	}
	fp, err := dns01.BuildFull(cfg)
	if err != nil {
		return directory.ACMEDNSProvider{}, nil, err
	}
	return cfg, fp, nil
}

func (s *Server) buildDesiredDNSRecords(dd directory.DomainDetail) ([]dnssync.DesiredRecord, error) {
	info, hasDKIM, err := s.dir.GetDKIMKeyInfo(dd.Name)
	if err != nil {
		return nil, err
	}
	dkimName, dkimVal := "", ""
	if hasDKIM {
		dkimName = info.Selector + "._domainkey." + dd.Name
		dkimVal = info.PublicTXT
	}
	sts, found, err := s.dir.GetMTASTSSettings()
	if err != nil {
		return nil, err
	}
	if !found {
		sts = directory.MTASTSSettings{}
	}
	httpsRec, hasHTTPS := ComputeServerHTTPSRecord(s.dir, s.paths.ServerHostname())
	opts := DomainDNSOptions{
		MTASTSEnabled:       dd.MTASTSEnabled,
		WKDEnabled:          dd.WKDEnabled,
		HKPEnabled:          dd.HKPEnabled,
		DANEEnabled:         dd.DANEEnabled,
		LDAPSRVEnabled:      dd.LDAPSRVEnabled,
		TLSAValue:           ComputeServerTLSA(s.dir, s.paths.ServerHostname(), ""),
		EgressIPs:           s.domainEgressIPs(dd.Name),
		ACMEChallengeTarget: s.acmeChallengeTargetForDomain(dd.Name),
		ExtraDKIMKeys:       s.extraDKIMKeys(dd.Name),
		DMARCPolicy:         s.domainDMARCPolicyOptByName(dd.Name),
		SPFFlattener:        s.domainSPFFlattenerOptByName(dd.Name),
		WildcardSubdomainMX: s.wildcardSubdomainMXEnabled(dd.Name),
		HTTPSRecordEnabled:  hasHTTPS,
		HTTPSRecordValue:    httpsRec,
	}
	prescribed := PrescribeDomainDNSWithOptions(dd.Name, s.paths.ServerHostname(), dkimName, dkimVal, sts, opts)
	out := make([]dnssync.DesiredRecord, 0, len(prescribed))
	for i := range prescribed {
		out = append(out, dnssync.DesiredRecord{
			Label: prescribed[i].Label,
			Group: dnssync.ClassifyLabelGroup(prescribed[i].Label),
			Name:  prescribed[i].Name,
			Type:  prescribed[i].Type,
			Value: prescribed[i].Value,
		})
	}
	return out, nil
}

func (s *Server) recordDNSSyncFailure(dd directory.DomainDetail, pol directory.DomainDNSSyncPolicy, trigger string, dryRun bool, actor string, startedAt int64, err error) int64 {
	finishedAt := time.Now().UnixMilli()
	run := directory.DNSSyncRun{
		DomainID: dd.ID, DomainName: dd.Name, TriggerKind: trigger, Mode: pol.Mode,
		DryRun: dryRun, Status: directory.DNSSyncStatusFailed, ErrorCount: 1,
		DetailsJSON: "[]", ErrorMessage: err.Error(), StartedAt: startedAt, FinishedAt: finishedAt, Actor: actor,
	}
	runID, iErr := s.dir.InsertDNSSyncRun(run)
	if iErr != nil && s.logger != nil {
		s.logger.Warn(logging.Admin, "dns_sync.insert_run_failed", logging.Fields{"domain": dd.Name, "err": iErr.Error()})
	}
	if uErr := s.dir.UpdateDomainDNSSyncState(dd.ID, directory.DNSSyncStatusFailed, pol.LastDriftCount, err.Error(), finishedAt, 0); uErr != nil && s.logger != nil {
		s.logger.Warn(logging.Admin, "dns_sync.update_state_failed", logging.Fields{"domain": dd.Name, "err": uErr.Error()})
	}
	observability.RecordDNSSyncRun(trigger, directory.DNSSyncStatusFailed)
	s.emitDNSSyncWebhook(dd, directory.WebhookEventDNSSyncFailed, actor, map[string]any{
		"run_id": runID, "trigger": trigger, "status": directory.DNSSyncStatusFailed, "error": err.Error(),
	})
	return runID
}

func (s *Server) finishDNSSyncRun(
	dd directory.DomainDetail,
	pol directory.DomainDNSSyncPolicy,
	provCfg directory.ACMEDNSProvider,
	plan dnssync.SyncPlan,
	trigger string,
	dryRun bool,
	actor string,
	startedAt int64,
	rErr error,
) int64 {
	finishedAt := time.Now().UnixMilli()
	detailsBytes, mErr := json.Marshal(plan.Diffs)
	if mErr != nil {
		detailsBytes = []byte("[]")
	}
	errMsg := plan.ErrorMessage
	if errMsg == "" && rErr != nil {
		errMsg = rErr.Error()
	}
	run := directory.DNSSyncRun{
		DomainID: dd.ID, DomainName: dd.Name, ProviderID: provCfg.ID, ProviderName: provCfg.Name,
		TriggerKind: trigger, Mode: pol.Mode, DryRun: dryRun, Status: plan.Status,
		InSyncCount: plan.InSyncCount, DriftCount: plan.DriftCount, AppliedCount: plan.AppliedCount,
		SkippedCount: plan.SkippedCount, OutOfZoneCount: plan.OutOfZoneCount, ErrorCount: plan.ErrorCount,
		DetailsJSON: string(detailsBytes), ErrorMessage: errMsg, StartedAt: startedAt, FinishedAt: finishedAt, Actor: actor,
	}
	runID, iErr := s.dir.InsertDNSSyncRun(run)
	if iErr != nil && s.logger != nil {
		s.logger.Warn(logging.Admin, "dns_sync.insert_run_failed", logging.Fields{"domain": dd.Name, "err": iErr.Error()})
	}
	syncedAt := int64(0)
	if !dryRun && plan.AppliedCount > 0 {
		syncedAt = finishedAt
	}
	if uErr := s.dir.UpdateDomainDNSSyncState(dd.ID, plan.Status, plan.DriftCount, errMsg, finishedAt, syncedAt); uErr != nil && s.logger != nil {
		s.logger.Warn(logging.Admin, "dns_sync.update_state_failed", logging.Fields{"domain": dd.Name, "err": uErr.Error()})
	}
	s.refreshDNSSyncMetricsAndWebhook(dd, plan, runID, trigger, actor)
	return runID
}

func (s *Server) refreshDNSSyncMetricsAndWebhook(dd directory.DomainDetail, plan dnssync.SyncPlan, runID int64, trigger, actor string) {
	observability.RecordDNSSyncRun(trigger, plan.Status)
	if st, err := s.dir.GetDNSSyncStats(); err == nil {
		observability.SetDNSSyncDriftGauges(st.DriftDomains, st.DriftRecords)
	}
	evType := dnsSyncWebhookEvent(plan.Status)
	if evType == "" {
		return
	}
	s.emitDNSSyncWebhook(dd, evType, actor, map[string]any{
		"run_id":        runID,
		"trigger":       trigger,
		"status":        plan.Status,
		"drift_count":   plan.DriftCount,
		"applied_count": plan.AppliedCount,
		"error_count":   plan.ErrorCount,
		"error":         plan.ErrorMessage,
	})
}

func dnsSyncWebhookEvent(status string) string {
	switch status {
	case directory.DNSSyncStatusFailed, directory.DNSSyncStatusPartial:
		return directory.WebhookEventDNSSyncFailed
	case directory.DNSSyncStatusRepaired:
		return directory.WebhookEventDNSSyncRepaired
	case directory.DNSSyncStatusDrift:
		return directory.WebhookEventDNSSyncDrift
	default:
		return ""
	}
}

func (s *Server) emitDNSSyncWebhook(dd directory.DomainDetail, evType, actor string, data map[string]any) {
	emitter, ok := s.dir.(interface{ EmitWebhookEvent(directory.WebhookEvent) })
	if !ok {
		return
	}
	emitter.EmitWebhookEvent(directory.WebhookEvent{
		EventType:  evType,
		DomainID:   dd.ID,
		DomainName: dd.Name,
		Actor:      actor,
		Data:       data,
		OccurredAt: time.Now().UnixMilli(),
	})
}

// RunDNSSyncSweep evaluates all enabled domain DNS sync policies (or only due ones when scheduledOnly is true).
func (s *Server) RunDNSSyncSweep(ctx context.Context, trigger string, scheduledOnly bool, actor string) ([]map[string]any, error) {
	globalCfg, _, err := s.dir.GetDNSSyncSettings()
	if err != nil {
		return nil, err
	}
	if scheduledOnly && !globalCfg.Enabled {
		return nil, nil
	}
	policies, err := s.dir.ListDomainDNSSyncPolicies()
	if err != nil {
		return nil, err
	}
	nowMs := time.Now().UnixMilli()
	var results []map[string]any
	for i := range policies {
		pol := policies[i]
		if !dnsSyncPolicyEligible(pol, globalCfg, scheduledOnly, nowMs) {
			continue
		}
		dryRun := pol.Mode != directory.DNSSyncModeAutoRepair
		plan, runID, rErr := s.ExecuteDomainDNSSync(ctx, pol.DomainID, dryRun, trigger, actor)
		entry := map[string]any{"domain": pol.DomainName, "run_id": runID, "status": plan.Status, "drift_count": plan.DriftCount, "applied_count": plan.AppliedCount}
		if rErr != nil {
			entry["error"] = rErr.Error()
		}
		results = append(results, entry)
	}
	return results, nil
}

func dnsSyncPolicyEligible(pol directory.DomainDNSSyncPolicy, globalCfg directory.DNSSyncSettings, scheduledOnly bool, nowMs int64) bool {
	if pol.Mode == "" || pol.Mode == directory.DNSSyncModeDisabled {
		return false
	}
	if !scheduledOnly {
		return true
	}
	intervalMin := pol.CheckIntervalMinutes
	if intervalMin <= 0 {
		intervalMin = globalCfg.CheckIntervalMinutes
	}
	if intervalMin <= 0 {
		intervalMin = directory.DefaultDNSSyncCheckIntervalMinutes
	}
	return pol.LastCheckedAt == 0 || nowMs-pol.LastCheckedAt >= int64(intervalMin)*60_000
}
