package admin

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"hermex/internal/directory"
)

func newObsFakeDir(roles ...directory.AdminRole) *fakeDir {
	d := oauthAPIDir(roles...)
	cfg := directory.DefaultObservabilitySettings()
	d.obsSettings = &cfg
	return d
}

func newObsTestServer(t *testing.T, d *fakeDir) (*Server, *httptest.Server) {
	t.Helper()
	srv := NewServer(d, fakePaths{root: t.TempDir()}, []byte("obs-test-admin-secret-key-32bytes"))
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return srv, ts
}

func makeObsAdminSession(t *testing.T, srv *Server, login string, uid int64) (sess, csrf string) {
	t.Helper()
	return srv.issueSession(login, uid)
}

func readRespBody(t *testing.T, resp *http.Response) string {
	t.Helper()
	raw, err := io.ReadAll(resp.Body)
	if cerr := resp.Body.Close(); cerr != nil && err == nil {
		err = cerr
	}
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	return string(raw)
}

func mustUnmarshalJSON[T any](t *testing.T, raw string) T {
	t.Helper()
	var out T
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("unmarshal JSON: %v; body=%s", err, raw)
	}
	return out
}

func writeTestText(t *testing.T, w http.ResponseWriter, body string) {
	t.Helper()
	if _, err := io.WriteString(w, body); err != nil {
		t.Fatalf("write response: %v", err)
	}
}

func TestAdminMetricsAuthModesAndFederation(t *testing.T) {
	daemonTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthz":
			w.Header().Set("Content-Type", "application/json")
			writeTestText(t, w, `{"version":"1.0.0","uptime_seconds":42,"ok":true,"checks":{"db":"ok"}}`)
		case "/metrics":
			w.Header().Set("Content-Type", "text/plain; version=0.0.4")
			writeTestText(t, w, "# TYPE hermex_mta_deliveries_total counter\nhermex_mta_deliveries_total{result=\"ok\"} 7\n")
		default:
			http.NotFound(w, r)
		}
	}))
	defer daemonTarget.Close()

	d := newObsFakeDir()
	d.perms = []directory.Permission{{Name: directory.PermSystemAdminRO}}
	d.healthTargets = []directory.HealthTarget{{ID: 1, Name: "mta", URL: daemonTarget.URL + "/healthz"}}
	d.tlsCerts = []directory.TLSCertInfo{{Name: "mail.a.test", NotAfter: time.Now().Add(48 * time.Hour).UnixMilli()}}

	srv, ts := newObsTestServer(t, d)
	sessSysRO, csrfSysRO := makeObsAdminSession(t, srv, "sysro@a.test", 7)

	assertMetricsDisabledReturns404(t, d, ts.URL)
	d.obsSettings.MetricsEnabled = true

	_ = rotateTokenViaAPI(t, ts.URL, sessSysRO, csrfSysRO, http.StatusForbidden)
	d.perms = nil
	d.roles = []directory.AdminRole{{Role: directory.AdminSystem}}
	sessSys, csrfSys := makeObsAdminSession(t, srv, "sys@a.test", 7)
	plainToken := rotateTokenViaAPI(t, ts.URL, sessSys, csrfSys, http.StatusOK)

	assertMetricsUnauthAndBadBearer(t, ts.URL, sessSys)
	assertMetricsNonSystemBasicForbidden(t, d, ts.URL)
	assertMetricsValidBearerFederation(t, ts.URL, plainToken)
	assertMetricsSystemAdminROBasicAllowed(t, d, ts.URL)
}

func assertMetricsDisabledReturns404(t *testing.T, d *fakeDir, baseURL string) {
	t.Helper()
	d.obsSettings.MetricsEnabled = false
	resp := doAdminAPIReq(t, http.MethodGet, baseURL+"/admin/metrics", "", "", "")
	body := readRespBody(t, resp)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("metrics_enabled=false status = %d, want 404 (%s)", resp.StatusCode, body)
	}
}

func rotateTokenViaAPI(t *testing.T, baseURL, sess, csrf string, wantStatus int) string {
	t.Helper()
	resp := doAdminAPIReq(t, http.MethodPost, baseURL+"/admin/observability/metrics-token/rotate", sess, csrf, "")
	body := readRespBody(t, resp)
	if resp.StatusCode != wantStatus {
		t.Fatalf("rotate status = %d, want %d (%s)", resp.StatusCode, wantStatus, body)
	}
	if wantStatus != http.StatusOK {
		return ""
	}
	out := mustUnmarshalJSON[map[string]string](t, body)
	if !strings.HasPrefix(out["token"], "hxm_") || len(out["token"]) < 20 {
		t.Fatalf("unexpected token: %+v", out)
	}
	return out["token"]
}

func assertMetricsUnauthAndBadBearer(t *testing.T, baseURL, sessSys string) {
	t.Helper()
	unauthResp := doAdminAPIReq(t, http.MethodGet, baseURL+"/admin/metrics", "", "", "")
	_ = readRespBody(t, unauthResp)
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth /admin/metrics = %d, want 401", unauthResp.StatusCode)
	}
	req, err := http.NewRequest(http.MethodGet, baseURL+"/admin/metrics", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer hxm_wrong")
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessSys})
	badResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = readRespBody(t, badResp)
	if badResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad bearer with cookie /admin/metrics = %d, want 401", badResp.StatusCode)
	}
}

func assertMetricsNonSystemBasicForbidden(t *testing.T, d *fakeDir, baseURL string) {
	t.Helper()
	d.perms = nil
	d.roles = []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}}
	req, err := http.NewRequest(http.MethodGet, baseURL+"/admin/metrics", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth("dom@a.test", "secret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = readRespBody(t, resp)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("domain-admin Basic /admin/metrics = %d, want 403", resp.StatusCode)
	}
}

func assertMetricsValidBearerFederation(t *testing.T, baseURL, plainToken string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, baseURL+"/admin/metrics", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+plainToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body := readRespBody(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid bearer /admin/metrics = %d, want 200 (%s)", resp.StatusCode, body)
	}
	for _, want := range []string{
		`hermex_mta_deliveries_total{result="ok",service="mta",node_id="0"} 7`,
		`hermex_daemon_up{node_id="0",service="mta",status="up"} 1`,
		`hermex_tls_cert_expiry_seconds{name="mail.a.test"}`,
		`hermex_alert_rules_total{enabled="true"}`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/admin/metrics output missing %q\nbody:\n%s", want, body)
		}
	}
}

func assertMetricsSystemAdminROBasicAllowed(t *testing.T, d *fakeDir, baseURL string) {
	t.Helper()
	d.roles = nil
	d.perms = []directory.Permission{{Name: directory.PermSystemAdminRO}}
	req, err := http.NewRequest(http.MethodGet, baseURL+"/admin/metrics", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth("sysro@a.test", "secret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = readRespBody(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("SystemAdminRO Basic /admin/metrics = %d, want 200", resp.StatusCode)
	}
}

func TestObservabilitySettingsSSRFSecretPreservationAndOTLPTest(t *testing.T) {
	otlpHits := 0
	otlpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		otlpHits++
		w.WriteHeader(http.StatusOK)
	}))
	defer otlpSrv.Close()

	d := newObsFakeDir(directory.AdminRole{Role: directory.AdminSystem})
	srv, ts := newObsTestServer(t, d)
	sess, csrf := makeObsAdminSession(t, srv, "sys@a.test", 7)

	ssrfResp := doAdminAPIReq(t, http.MethodPut, ts.URL+"/admin/observability/settings", sess, csrf,
		`{"otel_enabled":true,"otel_endpoint":"`+otlpSrv.URL+`/v1/traces","otel_allow_internal":false}`)
	_ = readRespBody(t, ssrfResp)
	if ssrfResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("SSRF OTLP URL accepted with status %d, want 400", ssrfResp.StatusCode)
	}

	putResp := doAdminAPIReq(t, http.MethodPut, ts.URL+"/admin/observability/settings", sess, csrf,
		`{"metrics_enabled":true,"metrics_domain_labels":true,"otel_enabled":true,"otel_endpoint":"`+otlpSrv.URL+`/v1/traces","otel_insecure":true,"otel_allow_internal":true,"otel_headers":"Authorization: Bearer topsecret","otel_sample_rate":1}`)
	putBody := readRespBody(t, putResp)
	if putResp.StatusCode != http.StatusOK || strings.Contains(putBody, "topsecret") {
		t.Fatalf("PUT settings status=%d leaked/bad: %s", putResp.StatusCode, putBody)
	}

	put2Resp := doAdminAPIReq(t, http.MethodPut, ts.URL+"/admin/observability/settings", sess, csrf,
		`{"alert_eval_interval_sec":45}`)
	_ = readRespBody(t, put2Resp)
	if put2Resp.StatusCode != http.StatusOK {
		t.Fatalf("partial PUT status = %d", put2Resp.StatusCode)
	}
	if d.obsSettings.OTELHeaders != "Authorization: Bearer topsecret" || d.obsSettings.AlertEvalIntervalSec != 45 {
		t.Fatalf("partial PUT clobbered secret headers or interval: %+v", d.obsSettings)
	}

	testResp := doAdminAPIReq(t, http.MethodPost, ts.URL+"/admin/observability/otel/test", sess, csrf, "")
	testBody := readRespBody(t, testResp)
	if testResp.StatusCode != http.StatusOK || otlpHits == 0 {
		t.Fatalf("POST /otel/test failed: status=%d hits=%d body=%s", testResp.StatusCode, otlpHits, testBody)
	}
}

type recordedHookCalls struct {
	mu       sync.Mutex
	sigs     []string
	statuses []string
}

func validTestWebhookSig(secret, tsStr string, raw []byte, got string) bool {
	if tsStr == "" || got == "" {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	if _, err := mac.Write([]byte(tsStr + ".")); err != nil {
		return false
	}
	if _, err := mac.Write(raw); err != nil {
		return false
	}
	return got == "sha256="+hex.EncodeToString(mac.Sum(nil))
}

func newHMACRecordingWebhook(secret string, rec *recordedHookCalls) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if cerr := r.Body.Close(); cerr != nil && err == nil {
			err = cerr
		}
		sig := r.Header.Get("X-Hermex-Signature-256")
		tsStr := r.Header.Get("X-Hermex-Timestamp")
		if err != nil || !validTestWebhookSig(secret, tsStr, raw, sig) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var pl struct {
			Status string `json:"status"`
		}
		if jerr := json.Unmarshal(raw, &pl); jerr == nil {
			rec.mu.Lock()
			rec.sigs = append(rec.sigs, sig)
			rec.statuses = append(rec.statuses, pl.Status)
			rec.mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
}

func TestAlertTargetsRulesEvaluateHMACAndEmailDispatch(t *testing.T) {
	var rec recordedHookCalls
	hookSrv := newHMACRecordingWebhook("hook-secret-1", &rec)
	defer hookSrv.Close()

	d := newObsFakeDir(directory.AdminRole{Role: directory.AdminSystem})
	d.recentLogCounts = map[string]int64{mailboxUnusableEvent: 3}
	srv, ts := newObsTestServer(t, d)

	var mailedTo []string
	srv.SetAlertMailSender(func(_ context.Context, to, subject, _ string) error {
		mailedTo = append(mailedTo, to+":"+subject)
		return nil
	})
	sess, csrf := makeObsAdminSession(t, srv, "sys@a.test", 7)

	assertAlertTargetSSRFRejected(t, ts.URL, sess, csrf, hookSrv.URL)
	hookID := createTestAlertTarget(t, ts.URL, sess, csrf,
		`{"name":"OpsHook","kind":"webhook","url":"`+hookSrv.URL+`","secret":"hook-secret-1","allow_internal":true,"enabled":true}`)
	mailID := createTestAlertTarget(t, ts.URL, sess, csrf,
		`{"name":"OpsEmail","kind":"email","email_to":"ops@a.test","enabled":true}`)

	testResp := doAdminAPIReq(t, http.MethodPost, ts.URL+"/admin/alerts/targets/"+itoa64(hookID)+"/test", sess, csrf, "")
	if body := readRespBody(t, testResp); testResp.StatusCode != http.StatusOK {
		t.Fatalf("test alert target failed: %d %s", testResp.StatusCode, body)
	}

	ruleID := createTestAlertRule(t, ts.URL, sess, csrf, hookID, mailID)
	assertEvaluateCounts(t, ts.URL, sess, csrf, `"firing":1`)

	d.recentLogCounts[mailboxUnusableEvent] = 0
	assertEvaluateCounts(t, ts.URL, sess, csrf, `"resolved":1`)

	evResp := doAdminAPIReq(t, http.MethodGet, ts.URL+"/admin/alerts/events?rule_id="+itoa64(ruleID), sess, csrf, "")
	evBody := readRespBody(t, evResp)
	if evResp.StatusCode != http.StatusOK || !strings.Contains(evBody, `"status":"resolved"`) {
		t.Fatalf("events missing resolved record: status=%d body=%s", evResp.StatusCode, evBody)
	}
	if len(mailedTo) != 2 || len(rec.sigs) != 3 || !strings.Contains(strings.Join(rec.statuses, ","), "resolved") {
		t.Fatalf("unexpected dispatches mailed=%v sigs=%d statuses=%v", mailedTo, len(rec.sigs), rec.statuses)
	}
}

func assertAlertTargetSSRFRejected(t *testing.T, baseURL, sess, csrf, hookURL string) {
	t.Helper()
	resp := doAdminAPIReq(t, http.MethodPost, baseURL+"/admin/alerts/targets", sess, csrf,
		`{"name":"Blocked","kind":"webhook","url":"`+hookURL+`","allow_internal":false}`)
	_ = readRespBody(t, resp)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected SSRF 400 on internal alert target, got %d", resp.StatusCode)
	}
}

func assertEvaluateCounts(t *testing.T, baseURL, sess, csrf, wantSubstr string) {
	t.Helper()
	resp := doAdminAPIReq(t, http.MethodPost, baseURL+"/admin/alerts/evaluate", sess, csrf, "")
	body := readRespBody(t, resp)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, wantSubstr) {
		t.Fatalf("evaluate unexpected: status=%d body=%s (want %s)", resp.StatusCode, body, wantSubstr)
	}
}

func createTestAlertTarget(t *testing.T, baseURL, sess, csrf, payload string) int64 {
	t.Helper()
	resp := doAdminAPIReq(t, http.MethodPost, baseURL+"/admin/alerts/targets", sess, csrf, payload)
	body := readRespBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create alert target status=%d body=%s", resp.StatusCode, body)
	}
	out := mustUnmarshalJSON[directory.AlertTarget](t, body)
	if out.ID <= 0 {
		t.Fatalf("expected positive target ID, got %+v", out)
	}
	return out.ID
}

func createTestAlertRule(t *testing.T, baseURL, sess, csrf string, hookID, mailID int64) int64 {
	t.Helper()
	payload := `{"name":"MailboxUnusable","metric":"mailbox_failures_recent","operator":"gte","threshold":2,"window_seconds":300,"cooldown_seconds":60,"severity":"critical","enabled":true,"notify_resolved":true,"target_ids":[` + itoa64(hookID) + `,` + itoa64(mailID) + `]}`
	resp := doAdminAPIReq(t, http.MethodPost, baseURL+"/admin/alerts/rules", sess, csrf, payload)
	body := readRespBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create alert rule status=%d body=%s", resp.StatusCode, body)
	}
	out := mustUnmarshalJSON[directory.AlertRule](t, body)
	if out.ID <= 0 {
		t.Fatalf("expected positive rule ID, got %+v", out)
	}
	return out.ID
}

func itoa64(v int64) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}

func TestObservabilityUIRoutesAndCSRF(t *testing.T) {
	d := newObsFakeDir(directory.AdminRole{Role: directory.AdminSystem})
	srv, ts := newObsTestServer(t, d)
	sess, csrf := makeObsAdminSession(t, srv, "sys@a.test", 7)
	cookies := []*http.Cookie{
		{Name: sessionCookie, Value: sess},
		{Name: csrfCookie, Value: csrf},
	}

	pageResp := doAdminGetNoRedirect(t, ts.URL+"/admin/ui/observability", cookies)
	pageBody := readRespBody(t, pageResp)
	if pageResp.StatusCode != http.StatusOK || !strings.Contains(pageBody, "/admin/ui/observability/settings") {
		t.Fatalf("GET /admin/ui/observability failed: %d", pageResp.StatusCode)
	}

	badFormResp := doAdminFormPost(t, ts.URL+"/admin/ui/observability/token/rotate", url.Values{}, []*http.Cookie{{Name: sessionCookie, Value: sess}})
	_ = readRespBody(t, badFormResp)
	if badFormResp.StatusCode != http.StatusForbidden {
		t.Fatalf("missing CSRF on UI POST = %d, want 403", badFormResp.StatusCode)
	}

	req, err := http.NewRequest(http.MethodPost, ts.URL+"/admin/ui/observability/token/rotate", strings.NewReader(""))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set(csrfHeader, csrf)
	for _, ck := range cookies {
		req.AddCookie(ck)
	}
	rotResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	rotBody := readRespBody(t, rotResp)
	if rotResp.StatusCode != http.StatusOK || !strings.Contains(rotBody, "hxm_") {
		t.Fatalf("UI rotate token failed: status=%d body=%s", rotResp.StatusCode, rotBody)
	}
}
