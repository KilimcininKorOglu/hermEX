package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/observability"
)

func TestQuotaWarningAdminAPIAndMetrics(t *testing.T) {
	dir := systemAdminDir()
	dir.domains = []directory.DomainInfo{{ID: 1, Name: "example.test"}}
	srv := NewServer(dir, &config.Config{Hostname: "mail.example.test"}, []byte("test-secret"))
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	putQuotaPolicyOK(t, ts, dir.domains[0].ID)
	assertQuotaWarningMetrics(t, srv, dir)
	assertQuotaPolicyUnauthRejected(t, ts)
}

func putQuotaPolicyOK(t *testing.T, ts *httptest.Server, domID int64) {
	t.Helper()
	sess, csrf := loginCookies(t, ts)
	if csrf == "" {
		t.Fatal("expected CSRF cookie")
	}
	body, err := json.Marshal(directory.QuotaWarningPolicy{
		ScopeType: directory.BrandingScopeDomain, ScopeID: domID, Enabled: true,
		Thresholds: []int{80, 90, 95}, CooldownHours: 12, NotifyAdmin: true,
		AdminThresholdPct: 95, AdminEmail: "ops@example.test",
	})
	if err != nil {
		t.Fatal(err)
	}
	wantStatus(t, authedReq(t, ts, http.MethodPut, "/admin/quota-warnings/policies", sess, csrf, string(body)), http.StatusOK, "PUT quota policy")
}

func assertQuotaWarningMetrics(t *testing.T, srv *Server, dir *fakeDir) {
	t.Helper()
	if err := dir.RecordQuotaWarningTierSent("alice@example.test", dir.domains[0].Name, 960, 1000, 96, 95, true, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	sampleWarn, err := srv.measureAlertMetric(context.Background(), observability.MetricQuotaWarningMailboxes, 300)
	if err != nil || sampleWarn.Value != 1 {
		t.Fatalf("warn metric = %+v err=%v", sampleWarn, err)
	}
	sampleCrit, err := srv.measureAlertMetric(context.Background(), observability.MetricQuotaCriticalMailboxes, 300)
	if err != nil || sampleCrit.Value != 1 {
		t.Fatalf("crit metric = %+v err=%v", sampleCrit, err)
	}
}

func assertQuotaPolicyUnauthRejected(t *testing.T, ts *httptest.Server) {
	t.Helper()
	unauthReq, err := http.NewRequest(http.MethodGet, ts.URL+"/admin/quota-warnings/policies", nil)
	if err != nil {
		t.Fatal(err)
	}
	unauthResp, err := ts.Client().Do(unauthReq)
	if err != nil {
		t.Fatal(err)
	}
	closeCloser(t, "unauth resp", unauthResp.Body)
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth GET status = %d, want 401", unauthResp.StatusCode)
	}
}
