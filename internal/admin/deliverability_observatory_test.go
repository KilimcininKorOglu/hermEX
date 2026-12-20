package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func newDelivObsTestServer(t *testing.T, perms []directory.Permission) (*fakeDir, *httptest.Server, string, string) {
	t.Helper()
	d := &fakeDir{
		authOK:       true,
		uid:          1,
		perms:        perms,
		domains:      []directory.DomainInfo{{ID: 1, Name: "a.test"}, {ID: 2, Name: "b.test"}},
		domainDetail: directory.DomainDetail{ID: 1, Name: "a.test"},
		obsReport: directory.DeliverabilityObservatoryReport{
			Days:       7,
			PQCEnabled: true,
			TLS: directory.TLSSummaryStats{
				TotalSessions: 10, PQCSessions: 7, PQCSharePct: 70, TLS13Sessions: 9, TLS13SharePct: 90,
				ByVersion: map[string]int64{"TLS 1.3": 9}, ByCurve: map[string]int64{"X25519MLKEM768": 7},
			},
			WarmupIPs: []directory.WarmupIPHealth{{PoolName: "default", IP: "192.0.2.1", Enabled: true}},
		},
	}
	srv := NewServer(d, fakePaths{root: t.TempDir()}, []byte("test-secret"))
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	sess, csrf := loginCookies(t, ts)
	return d, ts, sess, csrf
}

func TestDeliverabilityObservatoryRBACAndFilters(t *testing.T) {
	sysDir, sysTS, sysSess, sysCSRF := newDelivObsTestServer(t, []directory.Permission{{Name: directory.PermSystemAdmin}})
	body := wantBody(t, declHTTP(t, sysTS, http.MethodGet, "/admin/deliverability/observatory?days=30&protocol=relay", sysSess, sysCSRF, nil), http.StatusOK, "system observatory")
	if !strings.Contains(body, "X25519MLKEM768") || !sysDir.obsLastFilter.IncludeWarmup || sysDir.obsLastFilter.Days != 30 {
		t.Fatalf("unexpected system observatory resp=%s filter=%+v", body, sysDir.obsLastFilter)
	}
	wantBody(t, declHTTP(t, sysTS, http.MethodGet, "/admin/deliverability/observatory?days=999", sysSess, sysCSRF, nil), http.StatusBadRequest, "reject invalid days")
	wantBody(t, declHTTP(t, sysTS, http.MethodGet, "/admin/deliverability/observatory?domain_id=abc", sysSess, sysCSRF, nil), http.StatusBadRequest, "reject invalid domain_id")

	domDir, domTS, domSess, domCSRF := newDelivObsTestServer(t, []directory.Permission{{Name: directory.PermDomainAdmin, Params: "1"}})
	domBody := wantBody(t, declHTTP(t, domTS, http.MethodGet, "/admin/deliverability/observatory?days=7&domain_id=1", domSess, domCSRF, nil), http.StatusOK, "domain observatory")
	if domDir.obsLastFilter.IncludeWarmup || domDir.obsLastFilter.AllScopes {
		t.Fatalf("domain admin must not request warmup/all scopes: %+v", domDir.obsLastFilter)
	}
	var parsed directory.DeliverabilityObservatoryReport
	mustNoErr(t, json.Unmarshal([]byte(domBody), &parsed), "decode dom obs")
	if len(parsed.WarmupIPs) != 0 {
		t.Fatalf("domain admin response leaked warmup IPs: %+v", parsed.WarmupIPs)
	}
	wantBody(t, declHTTP(t, domTS, http.MethodGet, "/admin/deliverability/observatory?domain_id=2", domSess, domCSRF, nil), http.StatusForbidden, "domain admin cross-domain forbidden")

	ui := wantBody(t, declHTTP(t, sysTS, http.MethodGet, "/admin/ui/deliverability-observatory", sysSess, sysCSRF, nil), http.StatusOK, "observatory ui")
	if !strings.Contains(ui, "delivobs-panel") {
		t.Fatal("UI missing delivobs-panel")
	}
}
