package admin

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
	"hermex/internal/storageanalytics"
)

func (s *Server) registerStorageAnalyticsRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/storage-analytics/overview", s.protect(http.HandlerFunc(s.handleStorageAnalyticsOverview)))
	mux.Handle("GET /admin/storage-analytics/chargeback", s.protect(http.HandlerFunc(s.handleStorageAnalyticsChargeback)))
	mux.Handle("POST /admin/storage-analytics/snapshot", s.protect(s.requireSystem(s.handleRunStorageSnapshot)))
	mux.Handle("GET /admin/storage-analytics/rates", s.protect(http.HandlerFunc(s.handleListChargebackRates)))
	mux.Handle("PUT /admin/storage-analytics/rates/{orgID}", s.protect(s.requireSystem(s.handleUpsertChargebackRate)))
	mux.Handle("DELETE /admin/storage-analytics/rates/{orgID}", s.protect(s.requireSystem(s.handleDeleteChargebackRate)))
	mux.Handle("GET /admin/storage-analytics/settings", s.protect(http.HandlerFunc(s.handleGetStorageAnalyticsSettings)))
	mux.Handle("PUT /admin/storage-analytics/settings", s.protect(s.requireSystem(s.handleSetStorageAnalyticsSettings)))

	mux.HandleFunc("GET /admin/ui/storage-analytics", s.handleUIStorageAnalyticsPage)
	mux.HandleFunc("POST /admin/ui/storage-analytics/snapshot", s.handleUIStorageSnapshot)
	mux.HandleFunc("POST /admin/ui/storage-analytics/rates", s.handleUISaveChargebackRate)
	mux.HandleFunc("POST /admin/ui/storage-analytics/rates/{orgID}/delete", s.handleUIDeleteChargebackRate)
	mux.HandleFunc("POST /admin/ui/storage-analytics/settings", s.handleUISaveStorageAnalyticsSettings)
}

// ReadStorageAnalytics reads live storage and attachment statistics for one mailbox store.
func (s *Server) ReadStorageAnalytics(maildir string) (objectstore.StoreStorageAnalytics, error) {
	return s.store.GetStorageAnalytics(maildir)
}

func (s *Server) storageStoreReader() storageanalytics.StoreReader {
	return s.ReadStorageAnalytics
}

func (s *Server) parseStorageOverviewQuery(r *http.Request) (storageanalytics.OverviewOptions, string) {
	q := r.URL.Query()
	orgID, domID, errMsg := parseStorageScopeQuery(q)
	if errMsg != "" {
		return storageanalytics.OverviewOptions{}, errMsg
	}
	days, inactiveDays, top, errMsg := parseStorageWindowQuery(q)
	if errMsg != "" {
		return storageanalytics.OverviewOptions{}, errMsg
	}
	kind := strings.ToLower(strings.TrimSpace(q.Get("account_kind")))
	if kind != "" && !validAccountKind(kind) {
		return storageanalytics.OverviewOptions{}, "invalid account_kind"
	}
	liveRaw := strings.TrimSpace(q.Get("live"))
	return storageanalytics.OverviewOptions{
		OrgID: orgID, DomainID: domID, Days: days, InactiveDays: inactiveDays,
		AccountKind: kind, TopLimit: top, Live: liveRaw == "1" || strings.EqualFold(liveRaw, "true"),
	}, ""
}

func parseStorageScopeQuery(q map[string][]string) (int64, int64, string) {
	getFirst := func(k string) string {
		if vals := q[k]; len(vals) > 0 {
			return vals[0]
		}
		return ""
	}
	orgID, err := parseOptionalInt64(getFirst("org_id"))
	if err != nil || orgID < 0 {
		return 0, 0, "invalid org_id"
	}
	domID, err := parseOptionalInt64(getFirst("domain_id"))
	if err != nil || domID < 0 {
		return 0, 0, "invalid domain_id"
	}
	return orgID, domID, ""
}

func parseStorageWindowQuery(q map[string][]string) (int, int, int, string) {
	getFirst := func(k string) string {
		if vals := q[k]; len(vals) > 0 {
			return vals[0]
		}
		return ""
	}
	days, err := parseOptionalBoundedInt(getFirst("days"), 30, 1, 365)
	if err != nil {
		return 0, 0, 0, "invalid days"
	}
	inactiveDays, err := parseOptionalBoundedInt(getFirst("inactive_days"), 0, 1, 3650)
	if err != nil {
		return 0, 0, 0, "invalid inactive_days"
	}
	top, err := parseOptionalBoundedInt(getFirst("top"), 10, 1, 100)
	if err != nil {
		return 0, 0, 0, "invalid top"
	}
	return days, inactiveDays, top, ""
}

func parseOptionalBoundedInt(raw string, def, minVal, maxVal int) (int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return def, nil
	}
	v, err := strconv.Atoi(trimmed)
	if err != nil || v < minVal || v > maxVal {
		return 0, strconv.ErrRange
	}
	return v, nil
}

func validAccountKind(kind string) bool {
	switch kind {
	case "user", "shared", "room", "equipment":
		return true
	default:
		return false
	}
}

func storageOverviewAllowed(sc ruleAccessScopes, orgID, domainID int64) bool {
	if sc.allRead {
		return true
	}
	if orgID > 0 && slices.Contains(sc.orgReadIDs, orgID) {
		return true
	}
	if domainID > 0 && slices.Contains(sc.domReadIDs, domainID) {
		return true
	}
	return false
}

func storageChargebackAllowed(sc ruleAccessScopes, orgID int64) bool {
	if sc.allRead {
		return true
	}
	return orgID > 0 && slices.Contains(sc.orgReadIDs, orgID)
}

func (s *Server) handleStorageAnalyticsOverview(w http.ResponseWriter, r *http.Request) {
	sc, err := s.callerComplianceScopes(claimsOf(r).UserID, false)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	opts, errMsg := s.parseStorageOverviewQuery(r)
	if errMsg != "" {
		http.Error(w, errMsg, http.StatusBadRequest)
		return
	}
	if !storageOverviewAllowed(sc, opts.OrgID, opts.DomainID) {
		http.Error(w, "forbidden: scope outside caller permissions", http.StatusForbidden)
		return
	}
	if opts.Live && !sc.allWrite {
		http.Error(w, "forbidden: live snapshot requires system admin", http.StatusForbidden)
		return
	}
	rep, err := storageanalytics.BuildOverview(s.dir, s.storageStoreReader(), opts, time.Now().UTC())
	if err != nil {
		s.fail(w, "storage analytics failed", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, rep)
}

func (s *Server) handleStorageAnalyticsChargeback(w http.ResponseWriter, r *http.Request) {
	sc, err := s.callerComplianceScopes(claimsOf(r).UserID, false)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	orgID, pErr := parseOptionalInt64(r.URL.Query().Get("org_id"))
	if pErr != nil || orgID < 0 {
		http.Error(w, "invalid org_id", http.StatusBadRequest)
		return
	}
	days, dErr := parseOptionalBoundedInt(r.URL.Query().Get("days"), 30, 1, 366)
	if dErr != nil {
		http.Error(w, "invalid days", http.StatusBadRequest)
		return
	}
	if !storageChargebackAllowed(sc, orgID) {
		http.Error(w, "forbidden: scope outside caller permissions", http.StatusForbidden)
		return
	}
	rep, err := storageanalytics.BuildChargebackReport(s.dir, orgID, days, time.Now().UTC())
	if err != nil {
		s.fail(w, "chargeback report failed", err, http.StatusInternalServerError)
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	s.writeChargebackResponse(w, rep, format)
}

func (s *Server) writeChargebackResponse(w http.ResponseWriter, rep storageanalytics.ChargebackReport, format string) {
	if format == "csv" {
		raw, csvErr := storageanalytics.RenderChargebackCSV(rep)
		if csvErr != nil {
			s.fail(w, "chargeback csv failed", csvErr, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="chargeback.csv"`)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		writeRawBytes(w, raw)
		return
	}
	if format != "" && format != "json" {
		http.Error(w, "invalid format", http.StatusBadRequest)
		return
	}
	writeJSON(w, rep)
}

func (s *Server) handleRunStorageSnapshot(w http.ResponseWriter, _ *http.Request) {
	res, err := storageanalytics.CollectSnapshot(s.dir, s.storageStoreReader(), time.Now().UTC())
	if err != nil {
		s.fail(w, "snapshot collection failed", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, res)
}

func (s *Server) handleListChargebackRates(w http.ResponseWriter, r *http.Request) {
	sc, err := s.callerComplianceScopes(claimsOf(r).UserID, false)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !sc.allRead {
		http.Error(w, "forbidden: system read required", http.StatusForbidden)
		return
	}
	plans, err := s.dir.ListChargebackRatePlans()
	if err != nil {
		s.fail(w, "could not list rate plans", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, plans)
}

func parseNonNegPathID(w http.ResponseWriter, r *http.Request, name string) (int64, bool) {
	raw := strings.TrimSpace(r.PathValue(name))
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v < 0 {
		http.Error(w, "invalid "+name, http.StatusBadRequest)
		return 0, false
	}
	return v, true
}

func (s *Server) handleUpsertChargebackRate(w http.ResponseWriter, r *http.Request) {
	orgID, ok := parseNonNegPathID(w, r, "orgID")
	if !ok {
		return
	}
	var plan directory.ChargebackRatePlan
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&plan); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	plan.OrgID = orgID
	if err := s.dir.UpsertChargebackRatePlan(plan); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	saved, found, err := s.dir.GetChargebackRatePlan(orgID)
	if err != nil {
		s.fail(w, "could not read saved rate plan", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "rate plan not found", http.StatusNotFound)
		return
	}
	writeJSON(w, saved)
}

func (s *Server) handleDeleteChargebackRate(w http.ResponseWriter, r *http.Request) {
	orgID, ok := parseNonNegPathID(w, r, "orgID")
	if !ok {
		return
	}
	deleted, err := s.dir.DeleteChargebackRatePlan(orgID)
	if err != nil {
		s.fail(w, "could not delete rate plan", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "rate plan not found", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleGetStorageAnalyticsSettings(w http.ResponseWriter, r *http.Request) {
	sc, err := s.callerComplianceScopes(claimsOf(r).UserID, false)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !sc.allRead {
		http.Error(w, "forbidden: system read required", http.StatusForbidden)
		return
	}
	set, found, err := s.dir.GetStorageAnalyticsSettings()
	if err != nil {
		s.fail(w, "could not read analytics settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"settings": set, "configured": found})
}

func (s *Server) handleSetStorageAnalyticsSettings(w http.ResponseWriter, r *http.Request) {
	var set directory.StorageAnalyticsSettings
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&set); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if err := s.dir.SetStorageAnalyticsSettings(set); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	saved, found, err := s.dir.GetStorageAnalyticsSettings()
	if err != nil {
		s.fail(w, "could not read saved analytics settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"settings": saved, "configured": found})
}

func (s *Server) handleUIStorageAnalyticsPage(w http.ResponseWriter, r *http.Request) {
	cl, sc, ok := s.uiComplianceRulePage(w, r, false)
	if !ok {
		return
	}
	data := s.buildStorageAnalyticsUIData(r, cl, sc, "")
	s.render(w, r, "storage_analytics.html", data)
}

func (s *Server) buildStorageAnalyticsUIData(r *http.Request, cl claims, sc ruleAccessScopes, errKey string) map[string]any {
	failed := readFailures{}
	data := map[string]any{
		"Nav": "storageAnalytics", "CSRF": csrfCookieValue(r), "User": cl.Login,
		"ReadFailed": failed, "ErrKey": errKey, "CanWrite": sc.allWrite, "IsSystemRead": sc.allRead,
	}
	s.populateStorageSystemUIData(data, failed, sc)
	if orgs, oErr := s.dir.ListOrgs(); oErr == nil {
		data["Orgs"] = filterVisibleOrgs(orgs, sc)
	}
	opts, errMsg := s.parseStorageOverviewQuery(r)
	if errMsg != "" {
		opts = storageanalytics.OverviewOptions{Days: 30, TopLimit: 10}
		if data["ErrKey"] == "" {
			data["ErrKey"] = "storageanalytics.invalidInput"
		}
	}
	opts = defaultScopedStorageOpts(opts, sc)
	s.populateStorageReportUIData(data, sc, opts)
	data["Filter"] = opts
	return data
}

func (s *Server) populateStorageSystemUIData(data map[string]any, failed readFailures, sc ruleAccessScopes) {
	if !sc.allRead {
		return
	}
	set, found, err := s.dir.GetStorageAnalyticsSettings()
	if s.noteRead(failed, "storageAnalyticsSettings", "what.storageAnalyticsSettings", err) {
		data["Settings"] = set
		data["SettingsConfigured"] = found
	}
	if plans, pErr := s.dir.ListChargebackRatePlans(); pErr == nil {
		data["Rates"] = plans
	}
}

func defaultScopedStorageOpts(opts storageanalytics.OverviewOptions, sc ruleAccessScopes) storageanalytics.OverviewOptions {
	opts.Live = false
	if opts.OrgID != 0 || opts.DomainID != 0 || sc.allRead {
		return opts
	}
	if len(sc.orgReadIDs) > 0 {
		opts.OrgID = sc.orgReadIDs[0]
		return opts
	}
	if len(sc.domReadIDs) > 0 {
		opts.DomainID = sc.domReadIDs[0]
	}
	return opts
}

func filterVisibleOrgs(orgs []directory.OrgInfo, sc ruleAccessScopes) []directory.OrgInfo {
	if sc.allRead {
		return orgs
	}
	out := make([]directory.OrgInfo, 0, len(orgs))
	for i := range orgs {
		if slices.Contains(sc.orgReadIDs, orgs[i].ID) {
			out = append(out, orgs[i])
		}
	}
	return out
}

func (s *Server) populateStorageReportUIData(data map[string]any, sc ruleAccessScopes, opts storageanalytics.OverviewOptions) {
	if !storageOverviewAllowed(sc, opts.OrgID, opts.DomainID) {
		return
	}
	if rep, rErr := storageanalytics.BuildOverview(s.dir, nil, opts, time.Now().UTC()); rErr == nil {
		data["Overview"] = rep
	}
	if !storageChargebackAllowed(sc, opts.OrgID) {
		return
	}
	if cb, cErr := storageanalytics.BuildChargebackReport(s.dir, opts.OrgID, opts.Days, time.Now().UTC()); cErr == nil {
		data["Chargeback"] = cb
	}
}

func (s *Server) uiStorageSystemWrite(w http.ResponseWriter, r *http.Request) (claims, ruleAccessScopes, bool) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return claims{}, ruleAccessScopes{}, false
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return claims{}, ruleAccessScopes{}, false
	}
	if !validFormCSRF(r) {
		http.Error(w, "invalid csrf token", http.StatusForbidden)
		return claims{}, ruleAccessScopes{}, false
	}
	sc, err := s.callerComplianceScopes(cl.UserID, false)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return claims{}, ruleAccessScopes{}, false
	}
	if !sc.allWrite {
		http.Error(w, "forbidden: system admin required", http.StatusForbidden)
		return claims{}, ruleAccessScopes{}, false
	}
	return cl, sc, true
}

func (s *Server) handleUIStorageSnapshot(w http.ResponseWriter, r *http.Request) {
	cl, sc, ok := s.uiStorageSystemWrite(w, r)
	if !ok {
		return
	}
	if _, err := storageanalytics.CollectSnapshot(s.dir, s.storageStoreReader(), time.Now().UTC()); err != nil {
		s.render(w, r, "storage_analytics.html", s.buildStorageAnalyticsUIData(r, cl, sc, "storageanalytics.snapshotFailed"))
		return
	}
	http.Redirect(w, r, "/admin/ui/storage-analytics", http.StatusSeeOther)
}

func (s *Server) handleUISaveStorageAnalyticsSettings(w http.ResponseWriter, r *http.Request) {
	cl, sc, ok := s.uiStorageSystemWrite(w, r)
	if !ok {
		return
	}
	hour, hErr := strconv.Atoi(strings.TrimSpace(r.PostFormValue("snapshot_hour_utc")))
	inactive, iErr := strconv.Atoi(strings.TrimSpace(r.PostFormValue("inactive_days_default")))
	retention, rErr := strconv.Atoi(strings.TrimSpace(r.PostFormValue("retention_days")))
	if hErr != nil || iErr != nil || rErr != nil {
		s.render(w, r, "storage_analytics.html", s.buildStorageAnalyticsUIData(r, cl, sc, "storageanalytics.invalidInput"))
		return
	}
	set := directory.StorageAnalyticsSettings{
		Enabled:             r.PostFormValue("enabled") == "1",
		SnapshotHourUTC:     hour,
		InactiveDaysDefault: inactive,
		RetentionDays:       retention,
	}
	if err := s.dir.SetStorageAnalyticsSettings(set); err != nil {
		s.render(w, r, "storage_analytics.html", s.buildStorageAnalyticsUIData(r, cl, sc, "storageanalytics.invalidInput"))
		return
	}
	http.Redirect(w, r, "/admin/ui/storage-analytics", http.StatusSeeOther)
}

func (s *Server) handleUISaveChargebackRate(w http.ResponseWriter, r *http.Request) {
	cl, sc, ok := s.uiStorageSystemWrite(w, r)
	if !ok {
		return
	}
	plan, err := parseChargebackRateForm(r)
	if err != nil {
		s.render(w, r, "storage_analytics.html", s.buildStorageAnalyticsUIData(r, cl, sc, "storageanalytics.invalidInput"))
		return
	}
	if sErr := s.dir.UpsertChargebackRatePlan(plan); sErr != nil {
		s.render(w, r, "storage_analytics.html", s.buildStorageAnalyticsUIData(r, cl, sc, "storageanalytics.invalidInput"))
		return
	}
	http.Redirect(w, r, "/admin/ui/storage-analytics", http.StatusSeeOther)
}

func parseChargebackRateForm(r *http.Request) (directory.ChargebackRatePlan, error) {
	orgID, err := parseOptionalInt64(r.PostFormValue("org_id"))
	if err != nil || orgID < 0 {
		return directory.ChargebackRatePlan{}, strconv.ErrSyntax
	}
	mbCents, e1 := strconv.ParseInt(strings.TrimSpace(r.PostFormValue("price_per_mailbox_cents")), 10, 64)
	shCents, e2 := strconv.ParseInt(strings.TrimSpace(r.PostFormValue("price_per_shared_cents")), 10, 64)
	gibCents, e3 := strconv.ParseInt(strings.TrimSpace(r.PostFormValue("price_per_gib_cents")), 10, 64)
	outCents, e4 := strconv.ParseInt(strings.TrimSpace(r.PostFormValue("price_per_1k_outbound_cents")), 10, 64)
	inclGiB, e5 := strconv.ParseFloat(strings.TrimSpace(r.PostFormValue("included_gib_per_mailbox")), 64)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil {
		return directory.ChargebackRatePlan{}, strconv.ErrSyntax
	}
	return directory.ChargebackRatePlan{
		OrgID: orgID, Currency: r.PostFormValue("currency"),
		PricePerMailboxCents: mbCents, PricePerSharedCents: shCents,
		IncludedGiBPerMailbox: inclGiB, PricePerGiBCents: gibCents,
		PricePer1KOutboundCent: outCents,
	}, nil
}

func (s *Server) handleUIDeleteChargebackRate(w http.ResponseWriter, r *http.Request) {
	cl, sc, ok := s.uiStorageSystemWrite(w, r)
	if !ok {
		return
	}
	orgID, valid := parseNonNegPathID(w, r, "orgID")
	if !valid {
		return
	}
	if _, err := s.dir.DeleteChargebackRatePlan(orgID); err != nil {
		s.render(w, r, "storage_analytics.html", s.buildStorageAnalyticsUIData(r, cl, sc, "storageanalytics.deleteFailed"))
		return
	}
	http.Redirect(w, r, "/admin/ui/storage-analytics", http.StatusSeeOther)
}
