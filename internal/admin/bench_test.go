package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"hermex/internal/config"
	"hermex/internal/directory"
)

func TestBenchRESTRBACValidationAndPersistence(t *testing.T) {
	cfg := &config.Config{DatabaseDSN: "u:p@tcp(127.0.0.1:3306)/email", DataDir: t.TempDir()}
	sysDir := &fakeDir{authOK: true, uid: 1, roles: []directory.AdminRole{{Role: directory.AdminSystem}}}
	srv := NewServer(sysDir, cfg, []byte("0123456789abcdef0123456789abcdef"))
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	sysSess, sysCSRF := loginCookies(t, ts)

	assertBenchRBAC(t, cfg)
	wantStatus(t, authedJSON(t, ts, http.MethodPost, "/admin/bench/run", `{"workers":99,"protocols":["jmap"],"http_url":"http://127.0.0.1:1","user":"a","password":"b"}`, sysSess, sysCSRF), http.StatusBadRequest, "oversized workers")

	mockTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/jmap/session" {
			writeMust(t, w, `{"primaryAccounts":{"urn:ietf:params:jmap:mail":"a1"}}`)
			return
		}
		writeMust(t, w, `{"methodResponses":[]}`)
	}))
	t.Cleanup(mockTarget.Close)

	assertBenchRunAndUI(t, ts, sysDir, mockTarget.URL, sysSess, sysCSRF)
}

func assertBenchRBAC(t *testing.T, cfg *config.Config) {
	t.Helper()
	domDir := &fakeDir{authOK: true, uid: 3, roles: []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}}}
	domTS := httptest.NewServer(NewServer(domDir, cfg, []byte("0123456789abcdef0123456789abcdef")).Handler())
	t.Cleanup(domTS.Close)
	domSess, domCSRF := loginCookies(t, domTS)
	wantStatus(t, authedGET(t, domTS, "/admin/bench/runs", domSess), http.StatusForbidden, "domain admin list bench")
	wantStatus(t, authedJSON(t, domTS, http.MethodPost, "/admin/bench/run", `{"profile":"smoke"}`, domSess, domCSRF), http.StatusForbidden, "domain admin run bench")

	roDir := &fakeDir{authOK: true, uid: 2, perms: []directory.Permission{{Name: directory.PermSystemAdminRO}}}
	roTS := httptest.NewServer(NewServer(roDir, cfg, []byte("0123456789abcdef0123456789abcdef")).Handler())
	t.Cleanup(roTS.Close)
	roSess, roCSRF := loginCookies(t, roTS)
	emptyBody := wantBody(t, authedGET(t, roTS, "/admin/bench/runs", roSess), http.StatusOK, "ro list bench")
	if strings.TrimSpace(emptyBody) != "[]" {
		t.Fatalf("empty bench runs = %q, want []", emptyBody)
	}
	wantStatus(t, authedJSON(t, roTS, http.MethodPost, "/admin/bench/run", `{"profile":"smoke"}`, roSess, roCSRF), http.StatusForbidden, "ro run bench")
	wantStatus(t, authedJSON(t, roTS, http.MethodDelete, "/admin/bench/runs/1", "", roSess, roCSRF), http.StatusForbidden, "ro delete bench")
}

func assertBenchRunAndUI(t *testing.T, ts *httptest.Server, dir *fakeDir, targetURL, sess, csrf string) {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"profile": "custom", "protocols": []string{"jmap"}, "workers": 1, "duration_sec": 1,
		"http_url": targetURL, "user": "alice@example.test", "password": "never-persist-this",
	})
	if err != nil {
		t.Fatalf("marshal req: %v", err)
	}
	runBody := wantBody(t, authedJSON(t, ts, http.MethodPost, "/admin/bench/run", string(payload), sess, csrf), http.StatusOK, "run bench")
	if strings.Contains(runBody, "never-persist-this") {
		t.Fatalf("response leaked password")
	}
	var resp runBenchResp
	if err := json.Unmarshal([]byte(runBody), &resp); err != nil {
		t.Fatalf("decode runBenchResp: %v", err)
	}
	stored, ok, err := dir.GetBenchRun(resp.ID)
	if err != nil || !ok || strings.Contains(stored.ReportJSON, "never-persist-this") {
		t.Fatalf("stored row invalid or leaked password: ok=%t err=%v", ok, err)
	}
	uiBody := wantBody(t, htmxPOST(t, ts, "/admin/ui/status/bench", sess, csrf, url.Values{
		"profile": {"custom"}, "protocols": {"jmap"}, "workers": {"1"}, "duration_sec": {"1"},
		"http_url": {targetURL}, "user": {"alice@example.test"}, "password": {"ui-secret"},
	}), http.StatusOK, "ui bench")
	if !strings.Contains(uiBody, `id="status-bench"`) || strings.Contains(uiBody, "ui-secret") {
		t.Fatalf("unexpected UI bench output:\n%s", uiBody)
	}
	wantBody(t, authedJSON(t, ts, http.MethodDelete, "/admin/bench/runs/"+itoa64(resp.ID), "", sess, csrf), http.StatusOK, "delete bench")
}

func writeMust(t *testing.T, w http.ResponseWriter, body string) {
	t.Helper()
	if _, err := w.Write([]byte(body)); err != nil {
		t.Errorf("write mock: %v", err)
	}
}
