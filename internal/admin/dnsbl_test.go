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
)

type dnsblTestEnv struct {
	dir     *fakeDir
	ts      *httptest.Server
	srv     *Server
	sysSess string
	sysCSRF string
	hitSrv  *httptest.Server
	hits    int
}

func newDNSBLTestEnv(t *testing.T, resolver DNSResolver, isSystem bool) *dnsblTestEnv {
	t.Helper()
	var env dnsblTestEnv
	env.hitSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		env.hits++
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(env.hitSrv.Close)

	perms := []directory.Permission{{Name: directory.PermSystemAdmin}}
	if !isSystem {
		perms = []directory.Permission{{Name: directory.PermDomainAdmin, Params: "domain:1"}}
	}
	env.dir = &fakeDir{
		authOK: true,
		uid:    1,
		perms:  perms,
		domainDetail: directory.DomainDetail{
			ID:   1,
			Name: "acme.test",
		},
		alertTargets: map[int64]directory.AlertTarget{
			1: {ID: 1, Name: "hook-target", Kind: "webhook", Enabled: true, URL: env.hitSrv.URL, AllowInternal: true},
		},
		dnsblProviders: []directory.DNSBLProvider{
			{ID: 1, Zone: "zen.example.test", Name: "Zen Example", Enabled: true, Weight: 100, IPv6Supported: true},
		},
		egressPools: []directory.EgressIPPool{
			{ID: 10, Name: "default", Enabled: true, IsDefault: true},
		},
		egressIPs: []directory.EgressIP{
			{ID: 101, PoolID: 10, IP: "198.51.100.10", Enabled: true},
			{ID: 102, PoolID: 10, IP: "198.51.100.11", Enabled: true},
		},
	}
	env.srv = NewServer(env.dir, fakePaths{root: t.TempDir()}, []byte("test-secret"))
	env.srv.resolver = resolver
	env.ts = httptest.NewServer(env.srv.Handler())
	t.Cleanup(env.ts.Close)
	env.sysSess, env.sysCSRF = loginCookies(t, env.ts)
	return &env
}

func dnsblHTTP(t *testing.T, ts *httptest.Server, method, path, sess, csrf string, body any) *http.Response {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		mustNoErr(t, json.NewEncoder(&buf).Encode(body), "encode dnsbl req")
	}
	req, err := http.NewRequest(method, ts.URL+path, &buf)
	mustNoErr(t, err, "build request")
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sess})
	req.Header.Set("X-CSRF-Token", csrf)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	mustNoErr(t, err, "send request")
	return resp
}

func TestDNSBLAutoPauseAlertWebhookAndLastIPProtection(t *testing.T) {
	res := fakeResolver{
		host: map[string][]string{
			"2.0.0.127.zen.example.test":     {"127.0.0.2"},
			"10.100.51.198.zen.example.test": {"127.0.0.2"},
			"11.100.51.198.zen.example.test": {"127.0.0.2"},
		},
		txt: map[string][]string{
			"10.100.51.198.zen.example.test": {"Listed on zen"},
			"11.100.51.198.zen.example.test": {"Listed on zen"},
		},
	}
	env := newDNSBLTestEnv(t, res, true)
	run, err := env.srv.RunDNSBLSweep(context.Background(), "manual", "", true, "admin@acme.test")
	if err != nil {
		t.Fatalf("RunDNSBLSweep: %v", err)
	}
	if run.IPsListed != 2 || run.IPsAutoPaused != 1 {
		t.Fatalf("expected 2 listed and 1 auto-paused (last IP protected), got %+v", run)
	}
	assertAutoPauseAndLastIPProtected(t, env)
}

func assertAutoPauseAndLastIPProtected(t *testing.T, env *dnsblTestEnv) {
	t.Helper()
	if !env.dir.egressIPs[0].Paused || !strings.HasPrefix(env.dir.egressIPs[0].PauseReason, directory.DNSBLPauseReasonPrefix) {
		t.Fatalf("expected first egress IP auto-paused with dnsbl prefix, got %+v", env.dir.egressIPs[0])
	}
	if env.dir.egressIPs[1].Paused {
		t.Fatalf("expected second (last active) IP to remain unpaused under prevent_pause_last_ip")
	}
	st2, ok, err := env.dir.GetDNSBLIPStatus("198.51.100.11")
	if err != nil || !ok || st2.PauseSkippedReason == "" {
		t.Fatalf("expected pause_skipped_reason on last active IP, got ok=%t st=%+v err=%v", ok, st2, err)
	}
	if env.hits == 0 || len(env.dir.alertEvents) == 0 {
		t.Fatalf("expected direct alert target dispatch and alert_events row, hits=%d events=%d", env.hits, len(env.dir.alertEvents))
	}
}

func TestDNSBLAutoResumeRespectsManualPauseAndUnhealthyZone(t *testing.T) {
	wildRes := fakeResolver{
		host: map[string][]string{
			"1.0.0.127.zen.example.test":     {"127.0.0.2"},
			"2.0.0.127.zen.example.test":     {"127.0.0.2"},
			"10.100.51.198.zen.example.test": {"127.0.0.2"},
		},
	}
	env := newDNSBLTestEnv(t, wildRes, true)
	run, err := env.srv.RunDNSBLSweep(context.Background(), "scheduled", "", true, "scheduler")
	if err != nil {
		t.Fatalf("wild sweep: %v", err)
	}
	if run.IPsAutoPaused != 0 || run.ProvidersUnhealthy != 1 {
		t.Fatalf("unhealthy wildcard zone must never auto-pause, got %+v", run)
	}

	env.srv.resolver = fakeResolver{host: map[string][]string{"2.0.0.127.zen.example.test": {"127.0.0.2"}}}
	cfg := directory.DefaultDNSBLMonitorSettings()
	cfg.AutoResumeOnDelist = true
	mustNoErr(t, env.dir.SetDNSBLMonitorSettings(cfg), "set settings")
	env.dir.egressIPs[0].Paused = true
	env.dir.egressIPs[0].PauseReason = "dnsbl: zen.example.test"
	env.dir.egressIPs[1].Paused = true
	env.dir.egressIPs[1].PauseReason = "operator maintenance"
	mustNoErr(t, env.dir.UpsertDNSBLIPStatus(directory.DNSBLIPStatus{IP: "198.51.100.10", Status: directory.DNSBLIPStatusListed, AutoPaused: true}), "seed 10")
	mustNoErr(t, env.dir.UpsertDNSBLIPStatus(directory.DNSBLIPStatus{IP: "198.51.100.11", Status: directory.DNSBLIPStatusListed, AutoPaused: true}), "seed 11")
	run2, err := env.srv.RunDNSBLSweep(context.Background(), "scheduled", "", true, "scheduler")
	if err != nil {
		t.Fatalf("clean sweep: %v", err)
	}
	if run2.IPsAutoResumed != 1 || env.dir.egressIPs[0].Paused || !env.dir.egressIPs[1].Paused {
		t.Fatalf("only dnsbl-paused IP may auto-resume, got run=%+v ip0=%+v ip1=%+v", run2, env.dir.egressIPs[0], env.dir.egressIPs[1])
	}
}

func TestDNSBLAPIRBACAndHostileInputs(t *testing.T) {
	domEnv := newDNSBLTestEnv(t, fakeResolver{}, false)
	wantBody(t, dnsblHTTP(t, domEnv.ts, http.MethodGet, "/admin/dnsbl/settings", domEnv.sysSess, domEnv.sysCSRF, nil), http.StatusForbidden, "dom get settings")
	wantBody(t, dnsblHTTP(t, domEnv.ts, http.MethodPost, "/admin/dnsbl/providers", domEnv.sysSess, domEnv.sysCSRF, map[string]any{"zone": "x.test", "name": "X"}), http.StatusForbidden, "dom create provider")

	sysEnv := newDNSBLTestEnv(t, fakeResolver{}, true)
	wantBody(t, dnsblHTTP(t, sysEnv.ts, http.MethodGet, "/admin/dnsbl/runs?limit=-5", sysEnv.sysSess, sysEnv.sysCSRF, nil), http.StatusBadRequest, "neg limit")
	wantBody(t, dnsblHTTP(t, sysEnv.ts, http.MethodGet, "/admin/dnsbl/runs/notanid", sysEnv.sysSess, sysEnv.sysCSRF, nil), http.StatusBadRequest, "bad id")
	wantBody(t, dnsblHTTP(t, sysEnv.ts, http.MethodGet, "/admin/dnsbl/settings", sysEnv.sysSess, sysEnv.sysCSRF, nil), http.StatusOK, "sys get settings")
	assertDNSBLUIRender(t, sysEnv)
}

func assertDNSBLUIRender(t *testing.T, env *dnsblTestEnv) {
	t.Helper()
	body := wantBody(t, dnsblHTTP(t, env.ts, http.MethodGet, "/admin/ui/dnsbl-reputation", env.sysSess, env.sysCSRF, nil), http.StatusOK, "ui dnsbl page")
	if !strings.Contains(body, "dnsbl-panel") {
		t.Fatalf("DNSBL UI missing dnsbl-panel: %s", body[:min(len(body), 300)])
	}
}
