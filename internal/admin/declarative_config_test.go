package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/gitops"
)

func newDeclTestServer(t *testing.T, isSystem bool) (*fakeDir, *Server, *httptest.Server, string, string) {
	t.Helper()
	perms := []directory.Permission{{Name: directory.PermSystemAdmin}}
	if !isSystem {
		perms = []directory.Permission{{Name: directory.PermDomainAdmin, Params: "domain:1"}}
	}
	d := &fakeDir{
		authOK:       true,
		uid:          1,
		perms:        perms,
		domainDetail: directory.DomainDetail{ID: 1, Name: "acme.test"},
	}
	srv := NewServer(d, fakePaths{root: t.TempDir()}, []byte("test-secret"))
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	sess, csrf := loginCookies(t, ts)
	return d, srv, ts, sess, csrf
}

func declHTTP(t *testing.T, ts *httptest.Server, method, path, sess, csrf string, body any) *http.Response {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		mustNoErr(t, json.NewEncoder(&buf).Encode(body), "encode decl req")
	}
	req, err := http.NewRequest(method, ts.URL+path, &buf)
	mustNoErr(t, err, "new decl req")
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sess})
	req.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrf})
	req.Header.Set("X-CSRF-Token", csrf)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	mustNoErr(t, err, "do decl req")
	return resp
}

func TestDeclarativeConfigRESTLifecycleAndRBAC(t *testing.T) {
	_, _, domTS, domSess, domCSRF := newDeclTestServer(t, false)
	wantBody(t, declHTTP(t, domTS, http.MethodGet, "/admin/declarative-config/export", domSess, domCSRF, nil), http.StatusForbidden, "dom export 403")

	d, srv, ts, sess, csrf := newDeclTestServer(t, true)
	expBody := wantBody(t, declHTTP(t, ts, http.MethodGet, "/admin/declarative-config/export?format=yaml", sess, csrf, nil), http.StatusOK, "export yaml")
	if !strings.Contains(expBody, "apiVersion: hermex.io/v1") {
		t.Fatalf("export missing apiVersion: %s", expBody)
	}
	badManifest := "apiVersion: hermex.io/v1\nkind: DeclarativeConfig\nwebhooks:\n  - name: h\n    scope_type: global\n    url: https://example.test/h\n    events: [config.*]\n    secret_env: MY_SECRET\n"
	wantBody(t, declHTTP(t, ts, http.MethodPost, "/admin/declarative-config/validate", sess, csrf, map[string]any{"content": badManifest}), http.StatusBadRequest, "reject secret_env over REST")
	assertDeclApplyBaselineAndUI(t, d, srv, ts, sess, csrf)
}

func assertDeclApplyBaselineAndUI(t *testing.T, d *fakeDir, srv *Server, ts *httptest.Server, sess, csrf string) {
	t.Helper()
	manifest := "apiVersion: hermex.io/v1\nkind: DeclarativeConfig\ntransport_rules:\n  - name: r1\n    scope_type: global\n    priority: 10\n    enabled: true\n    direction: inbound\n    actions:\n      add_headers:\n        - name: X-GitOps-Test\n          value: ok\n"
	wantBody(t, declHTTP(t, ts, http.MethodPost, "/admin/declarative-config/diff", sess, csrf, map[string]any{"content": manifest}), http.StatusOK, "diff")
	wantBody(t, declHTTP(t, ts, http.MethodPost, "/admin/declarative-config/apply", sess, csrf, map[string]any{"content": manifest}), http.StatusOK, "apply")
	wantBody(t, declHTTP(t, ts, http.MethodPut, "/admin/declarative-config/baseline", sess, csrf, map[string]any{"content": manifest}), http.StatusOK, "save baseline")
	run, found, err := srv.CheckDeclarativeBaselineDrift(context.Background(), "scheduled", "scheduler")
	if err != nil || !found || run.Status != directory.DeclStatusInSync {
		t.Fatalf("expected in-sync baseline drift check, got run=%+v found=%t err=%v", run, found, err)
	}
	uiBody := wantBody(t, declHTTP(t, ts, http.MethodGet, "/admin/ui/declarative-config", sess, csrf, nil), http.StatusOK, "ui page")
	if !strings.Contains(uiBody, "declcfg-panel") {
		t.Fatalf("UI missing declcfg-panel")
	}
	if len(d.transportRules) != 1 || gitops.SHA256Hex([]byte(manifest)) == "" {
		t.Fatalf("expected 1 transport rule applied, got %d", len(d.transportRules))
	}
}
