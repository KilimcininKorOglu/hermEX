package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/reload"
)

func TestConfigReloadAPIUIAndRBAC(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"database_dsn":"u:p@tcp(127.0.0.1:3306)/email","data_dir":"/d","log_level":"info"}`), 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	sysDir := &fakeDir{
		authOK: true, uid: 1,
		roles: []directory.AdminRole{{Role: directory.AdminSystem}},
	}
	srv := NewServer(sysDir, cfg, []byte("0123456789abcdef0123456789abcdef"))
	srv.SetReloadCoordinator(reload.New(reload.Options{
		Daemon: "admin", ConfigPath: cfgPath, Initial: cfg, EpochReader: sysDir.GetSettingsEpoch,
	}))
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	sess, csrf := loginCookies(t, ts)

	assertConfigReloadSystemFlow(t, ts, sess, csrf)
	assertConfigReloadRBAC(t, cfg, cfgPath)
}

func assertConfigReloadSystemFlow(t *testing.T, ts *httptest.Server, sess, csrf string) {
	t.Helper()
	epBody := wantBody(t, authedGET(t, ts, "/admin/config/epoch", sess), http.StatusOK, "get epoch")
	if !strings.Contains(epBody, `"daemons":[`) || !strings.Contains(epBody, `"epoch":1`) {
		t.Fatalf("unexpected epoch body: %s", epBody)
	}
	rrBody := wantBody(t, authedGET(t, ts, "/admin/config/read-replica", sess), http.StatusOK, "get read replica")
	if !strings.Contains(rrBody, `"enabled":false`) {
		t.Fatalf("unexpected read-replica body: %s", rrBody)
	}
	bumpRaw := wantBody(t, authedJSON(t, ts, http.MethodPost, "/admin/config/epoch/bump", `{"reason":"api-test"}`, sess, csrf), http.StatusOK, "bump epoch")
	var ep directory.SettingsEpoch
	if err := json.Unmarshal([]byte(bumpRaw), &ep); err != nil || ep.Epoch != 2 {
		t.Fatalf("unexpected bump resp: %s err=%v", bumpRaw, err)
	}
	reloadRaw := wantBody(t, authedJSON(t, ts, http.MethodPost, "/admin/config/reload", `{"reason":"api-reload"}`, sess, csrf), http.StatusOK, "reload config")
	if !strings.Contains(reloadRaw, `"bumped":true`) || !strings.Contains(reloadRaw, `"results":[`) {
		t.Fatalf("unexpected reload resp: %s", reloadRaw)
	}
	uiBody := wantBody(t, htmxPOST(t, ts, "/admin/ui/status/epoch/bump", sess, csrf, url.Values{}), http.StatusOK, "ui bump")
	if !strings.Contains(uiBody, `id="status-reload"`) {
		t.Fatalf("unexpected ui bump body: %s", uiBody)
	}
}

func assertConfigReloadRBAC(t *testing.T, cfg *config.Config, cfgPath string) {
	t.Helper()
	roDir := &fakeDir{authOK: true, uid: 2, perms: []directory.Permission{{Name: directory.PermSystemAdminRO}}}
	roSrv := NewServer(roDir, cfg, []byte("0123456789abcdef0123456789abcdef"))
	roSrv.SetReloadCoordinator(reload.New(reload.Options{Daemon: "admin", ConfigPath: cfgPath, Initial: cfg, EpochReader: roDir.GetSettingsEpoch}))
	roTS := httptest.NewServer(roSrv.Handler())
	t.Cleanup(roTS.Close)
	roSess, roCSRF := loginCookies(t, roTS)
	wantStatus(t, authedGET(t, roTS, "/admin/config/epoch", roSess), http.StatusOK, "ro get epoch")
	wantStatus(t, authedJSON(t, roTS, http.MethodPost, "/admin/config/epoch/bump", `{}`, roSess, roCSRF), http.StatusForbidden, "ro bump")
	wantStatus(t, authedJSON(t, roTS, http.MethodPost, "/admin/config/reload", `{}`, roSess, roCSRF), http.StatusForbidden, "ro reload")

	domDir := &fakeDir{authOK: true, uid: 3, roles: []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}}}
	domSrv := NewServer(domDir, cfg, []byte("0123456789abcdef0123456789abcdef"))
	domTS := httptest.NewServer(domSrv.Handler())
	t.Cleanup(domTS.Close)
	domSess, domCSRF := loginCookies(t, domTS)
	wantStatus(t, authedGET(t, domTS, "/admin/config/epoch", domSess), http.StatusForbidden, "domain admin get epoch")
	wantStatus(t, authedJSON(t, domTS, http.MethodPost, "/admin/config/reload", `{}`, domSess, domCSRF), http.StatusForbidden, "domain admin reload")
}
