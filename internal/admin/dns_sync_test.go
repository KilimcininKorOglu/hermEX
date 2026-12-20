package admin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/observability"
)

type mockDNSWebhookState struct {
	mu      sync.Mutex
	records map[string]mockDNSWebhookRec
}

type mockDNSWebhookRec struct {
	Type  string `json:"type"`
	Name  string `json:"name"`
	FQDN  string `json:"fqdn,omitempty"`
	Value string `json:"value"`
	TTL   int    `json:"ttl,omitempty"`
}

func startMockDNSWebhook(t *testing.T, state *mockDNSWebhookState) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var pl struct {
			Action  string              `json:"action"`
			Records []mockDNSWebhookRec `json:"records"`
		}
		if err := json.NewDecoder(r.Body).Decode(&pl); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		state.mu.Lock()
		defer state.mu.Unlock()
		switch pl.Action {
		case "list":
			list := make([]mockDNSWebhookRec, 0, len(state.records))
			for _, rec := range state.records {
				list = append(list, rec)
			}
			writeTestJSON(t, w, map[string]any{"records": list})
		case "set":
			handleMockDNSWebhookSet(state, pl.Records)
			writeTestJSON(t, w, map[string]any{"ok": true})
		default:
			writeTestJSON(t, w, map[string]any{"ok": true})
		}
	}))
}

func handleMockDNSWebhookSet(state *mockDNSWebhookState, incoming []mockDNSWebhookRec) {
	if state.records == nil {
		state.records = map[string]mockDNSWebhookRec{}
	}
	rrsetKeys := make(map[string]bool, len(incoming))
	for _, rec := range incoming {
		rrsetKeys[strings.ToUpper(rec.Type)+"|"+strings.ToLower(rec.Name)] = true
	}
	for k, existing := range state.records {
		ek := strings.ToUpper(existing.Type) + "|" + strings.ToLower(existing.Name)
		if rrsetKeys[ek] {
			delete(state.records, k)
		}
	}
	for _, rec := range incoming {
		key := strings.ToUpper(rec.Type) + "|" + strings.ToLower(rec.Name) + "|" + rec.Value
		state.records[key] = rec
	}
}

func writeTestJSON(t *testing.T, w http.ResponseWriter, v any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		t.Errorf("encode json: %v", err)
	}
}

func TestDNSSyncRBACAndHostileInputs(t *testing.T) {
	domDir := &fakeDir{
		authOK:  true,
		uid:     2,
		domains: []directory.DomainInfo{{ID: 1, Name: "example.com"}},
		perms:   []directory.Permission{{Name: directory.PermDomainAdmin, Params: "domain:1"}},
	}
	domTS := adminServer(t, domDir)
	domSess, domCSRF := loginCookies(t, domTS)
	if domCSRF == "" {
		t.Fatal("expected csrf cookie for domain admin")
	}
	wantStatus(t, authedGET(t, domTS, "/admin/dns-sync/settings", domSess), http.StatusForbidden, "domain admin rejected")

	sysDir := systemAdminDir()
	sysDir.domains = []directory.DomainInfo{{ID: 1, Name: "example.com"}}
	sysTS := adminServer(t, sysDir)
	sysSess, sysCSRF := loginCookies(t, sysTS)
	wantStatus(t, authedReq(t, sysTS, http.MethodPut, "/admin/dns-sync/domains/1", sysSess, sysCSRF, `{"mode":"invalid"}`), http.StatusBadRequest, "invalid mode rejected")
}

func TestDNSSyncEndToEndPlanApplyDriftAndUI(t *testing.T) {
	state := &mockDNSWebhookState{records: map[string]mockDNSWebhookRec{}}
	hook := startMockDNSWebhook(t, state)
	defer hook.Close()

	dir := systemAdminDir()
	dir.domains = []directory.DomainInfo{{ID: 1, Name: "example.com"}}
	dir.domainDetail = directory.DomainDetail{ID: 1, Name: "example.com"}
	dir.dkimFound = true
	dir.dkimSelector = "hermex"
	dir.dkimPublicTXT = "v=DKIM1; k=rsa; p=TESTKEY"
	provID, err := dir.CreateACMEDNSProvider(directory.ACMEDNSProvider{
		Name:     "wh-main",
		Provider: directory.ACMEDNSProviderWebhook,
		Enabled:  true,
		Config:   map[string]string{"endpoint": hook.URL, "allow_internal": "true"},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(dir, &config.Config{Hostname: "mail.example.com"}, []byte("test-secret"))
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	sess, csrf := loginCookies(t, ts)

	assertDNSSyncPolicyAndPlan(t, ts, sess, csrf, provID)
	assertDNSSyncApplyAndSweep(t, srv, dir, ts, sess, csrf)
	assertDNSSyncDriftAutoRepairAndWebhook(t, srv, dir, state)
	assertDNSSyncUIAndMetrics(t, srv, ts, sess, csrf)
}

func assertDNSSyncPolicyAndPlan(t *testing.T, ts *httptest.Server, sess, csrf string, provID int64) {
	t.Helper()
	body := `{"mode":"auto_repair","provider_id":` + itoa(provID) + `,"record_groups":["mx","spf","dkim"]}`
	wantStatus(t, authedReq(t, ts, http.MethodPut, "/admin/dns-sync/domains/1", sess, csrf, body), http.StatusOK, "save policy")

	planBody := wantBody(t, authedReq(t, ts, http.MethodPost, "/admin/dns-sync/domains/1/plan", sess, csrf, `{}`), http.StatusOK, "plan domain")
	var out struct {
		RunID int64 `json:"run_id"`
		Plan  struct {
			Status     string `json:"status"`
			DriftCount int    `json:"drift_count"`
		} `json:"plan"`
	}
	if err := json.Unmarshal([]byte(planBody), &out); err != nil {
		t.Fatal(err)
	}
	if out.RunID <= 0 || out.Plan.Status != directory.DNSSyncStatusDrift || out.Plan.DriftCount != 3 {
		t.Fatalf("unexpected plan result: %+v", out)
	}
}

func assertDNSSyncApplyAndSweep(t *testing.T, srv *Server, dir *fakeDir, ts *httptest.Server, sess, csrf string) {
	t.Helper()
	applyBody := wantBody(t, authedReq(t, ts, http.MethodPost, "/admin/dns-sync/domains/1/apply", sess, csrf, `{}`), http.StatusOK, "apply domain")
	var out struct {
		Plan struct {
			Status       string `json:"status"`
			AppliedCount int    `json:"applied_count"`
		} `json:"plan"`
	}
	if err := json.Unmarshal([]byte(applyBody), &out); err != nil {
		t.Fatal(err)
	}
	if out.Plan.Status != directory.DNSSyncStatusRepaired || out.Plan.AppliedCount != 3 {
		t.Fatalf("unexpected apply result: %+v", out)
	}
	if _, err := srv.RunDNSSyncSweep(context.Background(), directory.DNSSyncTriggerSweep, false, "test"); err != nil {
		t.Fatal(err)
	}
	pol, _, err := dir.GetDomainDNSSyncPolicy(1)
	if err != nil || pol.LastStatus != directory.DNSSyncStatusInSync || pol.LastDriftCount != 0 {
		t.Fatalf("expected in_sync after sweep, got pol=%+v err=%v", pol, err)
	}
}

func assertDNSSyncDriftAutoRepairAndWebhook(t *testing.T, srv *Server, dir *fakeDir, state *mockDNSWebhookState) {
	t.Helper()
	state.mu.Lock()
	for k, rec := range state.records {
		if strings.EqualFold(rec.Type, "MX") {
			delete(state.records, k)
		}
	}
	state.records["MX|@|99 bad.invalid"] = mockDNSWebhookRec{Type: "MX", Name: "@", Value: "99 bad.invalid", TTL: 300}
	state.mu.Unlock()

	results, err := srv.RunDNSSyncSweep(context.Background(), directory.DNSSyncTriggerSweep, false, "scheduler")
	if err != nil || len(results) != 1 {
		t.Fatalf("expected 1 sweep result, got len=%d err=%v", len(results), err)
	}
	if results[0]["status"] != directory.DNSSyncStatusRepaired || results[0]["applied_count"] != 1 {
		t.Fatalf("expected drift auto-repaired (applied=1), got %+v", results[0])
	}
	pol, _, pErr := dir.GetDomainDNSSyncPolicy(1)
	if pErr != nil || pol.LastStatus != directory.DNSSyncStatusRepaired || pol.LastDriftCount != 0 {
		t.Fatalf("unexpected policy after repair: pol=%+v err=%v", pol, pErr)
	}
}

func assertDNSSyncUIAndMetrics(t *testing.T, srv *Server, ts *httptest.Server, sess, csrf string) {
	t.Helper()
	uiBody := wantBody(t, authedGET(t, ts, "/admin/ui/dns-sync", sess), http.StatusOK, "ui dns-sync page")
	if !strings.Contains(uiBody, "dns-sync-panel") {
		t.Fatalf("expected dns-sync-panel in UI response")
	}
	wantStatus(t, htmxPOST(t, ts, "/admin/ui/dns-sync/settings", sess, csrf, url.Values{
		"enabled":                {"on"},
		"check_interval_minutes": {"30"},
		"default_ttl_seconds":    {"300"},
		"run_retention_days":     {"14"},
	}), http.StatusOK, "ui save dns sync settings")
	sample, err := srv.measureAlertMetric(context.Background(), observability.MetricDNSDriftDomains, 300)
	if err != nil || sample.Value != 0 {
		t.Fatalf("expected 0 drift domains metric, got %+v err=%v", sample, err)
	}
}

func TestDNSSyncMCPToolsRegistered(t *testing.T) {
	dir := systemAdminDir()
	dir.domains = []directory.DomainInfo{{ID: 1, Name: "example.com"}}
	srv := NewServer(dir, &config.Config{Hostname: "mail.example.com"}, []byte("test-secret"))
	req := httptest.NewRequest(http.MethodPost, "/admin/mcp", nil)
	sess := mcpSession{srv: srv, auth: directory.MCPTokenAuth{UserID: 1, Username: "admin@example.com", Scope: directory.MCPScopeReadWrite}, perms: []directory.Permission{{Name: directory.PermSystemAdmin}}}
	req = req.WithContext(context.WithValue(req.Context(), mcpSessionKey{}, sess))
	mcpSrv := srv.mcpServerForRequest(req)
	if mcpSrv == nil {
		t.Fatal("expected mcp server")
	}
	clientTransport, serverTransport := mcp.NewInMemoryTransports()
	ctx := context.Background()
	ss, err := mcpSrv.Connect(ctx, serverTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cErr := ss.Close(); cErr != nil {
			t.Logf("close server session: %v", cErr)
		}
	}()
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1.0.0"}, nil)
	cs, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cErr := cs.Close(); cErr != nil {
			t.Logf("close client session: %v", cErr)
		}
	}()
	listRes, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(listRes.Tools))
	for _, tl := range listRes.Tools {
		names = append(names, tl.Name)
	}
	want := []string{"show_dns_sync_settings", "set_dns_sync_settings", "list_dns_sync_policies", "show_domain_dns_sync", "set_domain_dns_sync", "plan_domain_dns_sync", "apply_domain_dns_sync", "run_dns_sync_sweep", "list_dns_sync_runs", "show_dns_sync_run"}
	for _, w := range want {
		if !slices.Contains(names, w) {
			t.Fatalf("missing MCP tool %q in tools/list", w)
		}
	}
}

func (f *fakeDir) initDNSSyncMaps() {
	if f.dnsSyncPolicies == nil {
		f.dnsSyncPolicies = map[int64]directory.DomainDNSSyncPolicy{}
	}
	if f.dnsSyncRuns == nil {
		f.dnsSyncRuns = map[int64]directory.DNSSyncRun{}
	}
}

func (f *fakeDir) GetDNSSyncSettings() (directory.DNSSyncSettings, bool, error) {
	if err := f.readErrs["GetDNSSyncSettings"]; err != nil {
		return directory.DNSSyncSettings{}, false, err
	}
	if !f.dnsSyncSettingsSet {
		return directory.DefaultDNSSyncSettings(), true, nil
	}
	return f.dnsSyncSettings, true, nil
}

func (f *fakeDir) SetDNSSyncSettings(st directory.DNSSyncSettings) error {
	if err := validateFakeDNSSyncSettings(st); err != nil {
		return err
	}
	st = applyFakeDNSSyncDefaults(st)
	st.UpdatedAt = time.Now().UnixMilli()
	f.dnsSyncSettings = st
	f.dnsSyncSettingsSet = true
	return nil
}

func validateFakeDNSSyncSettings(st directory.DNSSyncSettings) error {
	if st.CheckIntervalMinutes != 0 && (st.CheckIntervalMinutes < 5 || st.CheckIntervalMinutes > 10080) {
		return errors.New("invalid check_interval_minutes")
	}
	if st.DefaultTTLSeconds != 0 && (st.DefaultTTLSeconds < 30 || st.DefaultTTLSeconds > 86400) {
		return errors.New("invalid default_ttl_seconds")
	}
	if st.RunRetentionDays != 0 && (st.RunRetentionDays < 1 || st.RunRetentionDays > 3650) {
		return errors.New("invalid run_retention_days")
	}
	return nil
}

func applyFakeDNSSyncDefaults(st directory.DNSSyncSettings) directory.DNSSyncSettings {
	if st.CheckIntervalMinutes == 0 {
		st.CheckIntervalMinutes = directory.DefaultDNSSyncCheckIntervalMinutes
	}
	if st.DefaultTTLSeconds == 0 {
		st.DefaultTTLSeconds = directory.DefaultDNSSyncTTLSeconds
	}
	if st.RunRetentionDays == 0 {
		st.RunRetentionDays = directory.DefaultDNSSyncRetentionDays
	}
	return st
}

func (f *fakeDir) GetDomainDNSSyncPolicy(domainID int64) (directory.DomainDNSSyncPolicy, bool, error) {
	f.initDNSSyncMaps()
	domName, found := f.lookupFakeDomainName(domainID)
	if !found {
		return directory.DomainDNSSyncPolicy{}, false, nil
	}
	pol, ok := f.dnsSyncPolicies[domainID]
	if !ok {
		return directory.DefaultDomainDNSSyncPolicy(domainID, domName), true, nil
	}
	pol.DomainName = domName
	pol.ProviderName = f.fakeDNSProviderName(pol.ProviderID)
	return pol, true, nil
}

func (f *fakeDir) lookupFakeDomainName(domainID int64) (string, bool) {
	for i := range f.domains {
		if f.domains[i].ID == domainID {
			return f.domains[i].Name, true
		}
	}
	return "", false
}

func (f *fakeDir) fakeDNSProviderName(pid *int64) string {
	if pid == nil || *pid <= 0 {
		return ""
	}
	for i := range f.acmeDNSProviders {
		if f.acmeDNSProviders[i].ID == *pid {
			return f.acmeDNSProviders[i].Name
		}
	}
	return ""
}

func (f *fakeDir) ListDomainDNSSyncPolicies() ([]directory.DomainDNSSyncPolicy, error) {
	f.initDNSSyncMaps()
	out := make([]directory.DomainDNSSyncPolicy, 0, len(f.domains))
	for i := range f.domains {
		pol, _, err := f.GetDomainDNSSyncPolicy(f.domains[i].ID)
		if err != nil {
			return nil, err
		}
		out = append(out, pol)
	}
	return out, nil
}

func (f *fakeDir) SetDomainDNSSyncPolicy(p directory.DomainDNSSyncPolicy) (bool, error) {
	f.initDNSSyncMaps()
	domName, found := f.lookupFakeDomainName(p.DomainID)
	if !found {
		return false, nil
	}
	if !directory.ValidDNSSyncMode(p.Mode) {
		return false, errors.New("invalid dns sync mode")
	}
	for _, g := range p.RecordGroups {
		if !directory.ValidDNSSyncGroup(g) {
			return false, errors.New("invalid dns sync group")
		}
	}
	if p.ProviderID != nil && *p.ProviderID > 0 {
		if err := f.validateFakeDNSSyncProvider(*p.ProviderID); err != nil {
			return false, err
		}
	}
	if len(p.RecordGroups) == 0 {
		p.RecordGroups = directory.DefaultDNSSyncGroups()
	}
	p.DomainName = domName
	p.UpdatedAt = time.Now().UnixMilli()
	f.dnsSyncPolicies[p.DomainID] = p
	return true, nil
}

func (f *fakeDir) validateFakeDNSSyncProvider(pid int64) error {
	for i := range f.acmeDNSProviders {
		if f.acmeDNSProviders[i].ID == pid {
			if strings.EqualFold(f.acmeDNSProviders[i].Provider, directory.ACMEDNSProviderAcmeDNS) {
				return errors.New("acmedns provider cannot be used for managed DNS sync")
			}
			return nil
		}
	}
	return errors.New("dns provider not found")
}

func (f *fakeDir) UpdateDomainDNSSyncState(domainID int64, status string, driftCount int, lastErr string, checkedAt, syncedAt int64) error {
	f.initDNSSyncMaps()
	pol, ok := f.dnsSyncPolicies[domainID]
	if !ok {
		domName, found := f.lookupFakeDomainName(domainID)
		if !found {
			return nil
		}
		pol = directory.DefaultDomainDNSSyncPolicy(domainID, domName)
	}
	pol.LastCheckedAt = checkedAt
	if syncedAt > 0 {
		pol.LastSyncedAt = syncedAt
	}
	pol.LastStatus = status
	pol.LastDriftCount = driftCount
	pol.LastError = lastErr
	f.dnsSyncPolicies[domainID] = pol
	return nil
}

func (f *fakeDir) InsertDNSSyncRun(run directory.DNSSyncRun) (int64, error) {
	f.initDNSSyncMaps()
	f.nextDNSSyncRunID++
	run.ID = f.nextDNSSyncRunID
	f.dnsSyncRuns[run.ID] = run
	return run.ID, nil
}

func (f *fakeDir) ListDNSSyncRuns(flt directory.DNSSyncRunFilter) ([]directory.DNSSyncRun, error) {
	f.initDNSSyncMaps()
	var out []directory.DNSSyncRun
	for _, r := range f.dnsSyncRuns {
		if flt.DomainID > 0 && r.DomainID != flt.DomainID {
			continue
		}
		if flt.Status != "" && r.Status != flt.Status {
			continue
		}
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b directory.DNSSyncRun) int {
		if a.ID > b.ID {
			return -1
		}
		return 1
	})
	if flt.Limit > 0 && len(out) > flt.Limit {
		out = out[:flt.Limit]
	}
	return out, nil
}

func (f *fakeDir) GetDNSSyncRun(id int64) (directory.DNSSyncRun, bool, error) {
	f.initDNSSyncMaps()
	r, ok := f.dnsSyncRuns[id]
	return r, ok, nil
}

func (f *fakeDir) PruneDNSSyncRuns(cutoffUnixMs int64) (int64, error) {
	f.initDNSSyncMaps()
	var n int64
	for id, r := range f.dnsSyncRuns {
		if r.StartedAt < cutoffUnixMs {
			delete(f.dnsSyncRuns, id)
			n++
		}
	}
	return n, nil
}

func (f *fakeDir) GetDNSSyncStats() (directory.DNSSyncStats, error) {
	f.initDNSSyncMaps()
	var st directory.DNSSyncStats
	for _, p := range f.dnsSyncPolicies {
		if p.Mode == "" || p.Mode == directory.DNSSyncModeDisabled {
			continue
		}
		st.EnabledDomains++
		if p.LastDriftCount > 0 {
			st.DriftDomains++
			st.DriftRecords += int64(p.LastDriftCount)
		}
		if p.LastStatus == directory.DNSSyncStatusFailed || p.LastStatus == directory.DNSSyncStatusPartial {
			st.FailedDomains++
		}
	}
	return st, nil
}

func (f *fakeDir) CountFailedDNSSyncRunsSince(sinceUnixMs int64) (int64, error) {
	f.initDNSSyncMaps()
	var n int64
	for _, r := range f.dnsSyncRuns {
		if (r.Status == directory.DNSSyncStatusFailed || r.Status == directory.DNSSyncStatusPartial) && r.StartedAt >= sinceUnixMs {
			n++
		}
	}
	return n, nil
}
