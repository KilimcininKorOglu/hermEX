package admin

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"hermex/internal/cluster"
	"hermex/internal/directory"
	"hermex/internal/podbridge"
)

// statusServer builds an admin server over a directory holding the given health
// targets.
func statusServer(t *testing.T, d *fakeDir, targets []directory.HealthTarget) *httptest.Server {
	t.Helper()
	d.healthTargets = targets
	srv := NewServer(d, fakePaths{root: t.TempDir()}, []byte("test-secret"))
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts
}

// daemonAnswering serves a fixed /healthz answer with the given status.
func daemonAnswering(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if _, err := w.Write([]byte(body)); err != nil {
			panic(err)
		}
	}))
	t.Cleanup(ts.Close)
	return ts
}

// refusingAddr returns an address that accepts and drops every connection, held
// open for the whole test so no other test server can reuse the port and turn the
// intended failure into a stray reply.
func refusingAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := ln.Close(); err != nil {
			panic(err)
		}
	})
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			if err := c.Close(); err != nil {
				return
			}
		}
	}()
	return ln.Addr().String()
}

// systemDir is a directory whose signed-in operator is a full system admin.
func systemDir() *fakeDir {
	return &fakeDir{authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}}}
}

// TestLiveStatusProbe proves the Live status page and JSON classify a reachable
// healthy daemon as Up and an unreachable one as Down.
func TestLiveStatusProbe(t *testing.T) {
	healthy := daemonAnswering(t, http.StatusOK, `{"service":"imap","version":"t","uptime_seconds":42,"ok":true}`)
	targets := []directory.HealthTarget{
		{ID: 1, Name: "imap", URL: healthy.URL + "/healthz"},
		{ID: 2, Name: "mta", URL: "http://" + refusingAddr(t) + "/healthz"},
	}
	ts := statusServer(t, systemDir(), targets)
	session, _ := loginCookies(t, ts)

	unauth := authedGET(t, ts, "/admin/status", "invalid-session")
	wantStatus(t, unauth, http.StatusUnauthorized, "unauthenticated status GET")

	page := wantBody(t, authedGET(t, ts, "/admin/ui/status", session), http.StatusOK, "status page")
	for _, want := range []string{"imap", "Up", "mta", "Down"} {
		wantContains(t, page, want, "the page reports each daemon and its state")
	}

	resp := authedGET(t, ts, "/admin/status", session)
	var got []struct{ Name, Status string }
	err := json.NewDecoder(resp.Body).Decode(&got)
	closeBody(t, resp.Body)
	mustNoErr(t, err, "decode status JSON")
	byName := map[string]string{}
	for _, r := range got {
		byName[r.Name] = r.Status
	}
	wantEq(t, byName["imap"], "Up", "the reachable daemon's status")
	if byName["mta"] != "Down" {
		t.Errorf("mta status = %q, want Down", byName["mta"])
	}
}

// TestDegradedNamesTheFailedCheck proves a degraded daemon's row says which
// readiness check failed and why, which is the question the operator opens the
// page with.
func TestDegradedNamesTheFailedCheck(t *testing.T) {
	sick := daemonAnswering(t, http.StatusServiceUnavailable,
		`{"service":"imap","version":"t","uptime_seconds":5,"ok":false,"checks":{"directory":"dial tcp: connection refused","spool":"ok"}}`)
	ts := statusServer(t, systemDir(), []directory.HealthTarget{{ID: 1, Name: "imap", URL: sick.URL + "/healthz"}})
	session, _ := loginCookies(t, ts)

	page := wantBody(t, authedGET(t, ts, "/admin/ui/status/panel", session), http.StatusOK, "status panel")
	wantContains(t, page, "Degraded", "the daemon is degraded")
	wantContains(t, page, "directory: dial tcp: connection refused", "the failed check and its error")
	if strings.Contains(page, "spool") {
		t.Errorf("a passing check is listed as a failure:\n%s", page)
	}
}

// TestHealthTargetsAreManagedFromThePanel proves a target added in the panel is
// probed on the next refresh and a removed one stops being probed, with no
// restart in between.
func TestHealthTargetsAreManagedFromThePanel(t *testing.T) {
	healthy := daemonAnswering(t, http.StatusOK, `{"version":"t","uptime_seconds":1,"ok":true}`)
	d := systemDir()
	ts := statusServer(t, d, nil)
	session, csrf := loginCookies(t, ts)

	empty := wantBody(t, authedGET(t, ts, "/admin/ui/status/panel", session), http.StatusOK, "empty panel")
	wantContains(t, empty, "No health targets configured", "the empty state")

	add := htmxPOST(t, ts, "/admin/ui/status/targets", session, csrf,
		url.Values{"name": {"imap"}, "url": {healthy.URL + "/healthz"}})
	wantStatus(t, add, http.StatusOK, "the add answers the refreshed table")
	if add.Header.Get("HX-Trigger") != "health-targets-changed" {
		t.Errorf("the add does not ask the page to refresh the status table")
	}
	panel := wantBody(t, authedGET(t, ts, "/admin/ui/status/panel", session), http.StatusOK, "panel after add")
	wantContains(t, panel, "imap", "the added daemon is probed")
	wantContains(t, panel, "Up", "the added daemon is up")

	del := htmxPOST(t, ts, "/admin/ui/status/targets/1/delete", session, csrf, url.Values{})
	wantStatus(t, del, http.StatusOK, "delete target")
	after := wantBody(t, authedGET(t, ts, "/admin/ui/status/panel", session), http.StatusOK, "panel after delete")
	wantContains(t, after, "No health targets configured", "the removed daemon is no longer probed")
}

// TestHealthTargetAddRefusals proves an unusable or duplicate target is refused
// with its reason and nothing is stored.
func TestHealthTargetAddRefusals(t *testing.T) {
	d := systemDir()
	ts := statusServer(t, d, []directory.HealthTarget{{ID: 1, Name: "imap", URL: "http://imap:8090/healthz"}})
	session, csrf := loginCookies(t, ts)

	bad := wantBody(t, htmxPOST(t, ts, "/admin/ui/status/targets", session, csrf, url.Values{"name": {""}, "url": {"x"}}),
		http.StatusOK, "invalid target")
	wantContains(t, bad, "Enter a name and an http or https URL", "the invalid-target reason")
	dup := wantBody(t, htmxPOST(t, ts, "/admin/ui/status/targets", session, csrf,
		url.Values{"name": {"imap"}, "url": {"http://other:8090/healthz"}}), http.StatusOK, "duplicate target")
	wantContains(t, dup, "already monitored", "the duplicate-name reason")
	wantEq(t, len(d.healthTargets), 1, "nothing new was stored")
}

// TestHealthTargetReadFailure proves an unreadable target list shows as a
// failure and is not rendered as an empty monitor.
func TestHealthTargetReadFailure(t *testing.T) {
	d := systemDir()
	d.readErrs = map[string]error{"ListHealthTargets": errors.New("db down")}
	ts := statusServer(t, d, nil)
	session, _ := loginCookies(t, ts)
	page := wantBody(t, authedGET(t, ts, "/admin/ui/status", session), http.StatusOK, "status page")
	wantContains(t, page, "Could not read the monitored daemons.", "the read failure")
	if strings.Contains(page, "No health targets configured") {
		t.Errorf("a failed read shows as an empty monitor:\n%s", page)
	}
	resp := authedGET(t, ts, "/admin/status", session)
	wantStatus(t, resp, http.StatusInternalServerError, "the JSON status on a failed read")
}

// TestLiveStatusRequiresSystem proves an org admin can neither view the Live
// status page nor change what it monitors.
func TestLiveStatusRequiresSystem(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminOrg, ScopeID: 1}}}
	ts := statusServer(t, d, []directory.HealthTarget{{ID: 1, Name: "imap", URL: "http://imap:8090/healthz"}})
	session, csrf := loginCookies(t, ts)
	for _, path := range []string{"/admin/ui/status", "/admin/ui/status/panel", "/admin/status"} {
		wantStatus(t, authedGET(t, ts, path, session), http.StatusForbidden, "org-admin "+path)
	}
	// The panel fetches every target URL from the server, so adding one is a request
	// the server makes on the operator's behalf.
	add := htmxPOST(t, ts, "/admin/ui/status/targets", session, csrf,
		url.Values{"name": {"internal"}, "url": {"http://169.254.169.254/latest"}})
	wantStatus(t, add, http.StatusForbidden, "org-admin add")
	wantStatus(t, htmxPOST(t, ts, "/admin/ui/status/targets/1/delete", session, csrf, url.Values{}),
		http.StatusForbidden, "org-admin delete")
	if len(d.healthTargets) != 1 || d.healthTargets[0].Name != "imap" {
		t.Errorf("targets %+v; want the one target kept", d.healthTargets)
	}
}

// TestUptimeText proves the uptime reads in its two largest units in both
// languages rather than as a raw second count.
func TestUptimeText(t *testing.T) {
	cases := []struct {
		secs   int64
		en, tr string
	}{
		{42, "42s", "42 sn"},
		{125, "2m 5s", "2 dk 5 sn"},
		{7260, "2h 1m", "2 sa 1 dk"},
		{71481, "19h 51m", "19 sa 51 dk"},
		{190000, "2d 4h", "2 gün 4 sa"},
	}
	for _, c := range cases {
		m := healthResult{Uptime: c.secs}.UptimeText()
		wantEq(t, translate("en", m), c.en, "English uptime")
		wantEq(t, translate("tr", m), c.tr, "Turkish uptime")
	}
}

type statusClusterStore struct {
	*fakeDir
}

func (s statusClusterStore) ResolveRoute(addr string) (string, int, bool) {
	if u, ok := s.knownUsers[strings.ToLower(addr)]; ok {
		return u.Maildir, u.Homeserver, true
	}
	return "", 0, false
}

func TestClusterLiveStatusProbesRemotePodsAndHandlesDownPod(t *testing.T) {
	healthy := daemonAnswering(t, http.StatusOK, `{"service":"imap","version":"v1","uptime_seconds":10,"ok":true}`)
	d := systemDir()
	d.healthTargets = []directory.HealthTarget{{ID: 1, Name: "imap", URL: healthy.URL + "/healthz"}}

	secret := []byte("status-cluster-secret")
	h1 := podbridge.NewHandler(podbridge.HandlerConfig{
		Accounts: d, Secret: secret, NodeID: 1,
		HealthProbe: func(context.Context) ([]podbridge.HealthProbeItem, error) {
			return []podbridge.HealthProbeItem{{Name: "remote-imap", URL: "http://127.0.0.1:8702/healthz", Status: "Up", LatencyMS: 2, Version: "v2", Uptime: 55}}, nil
		},
	})
	tsPod1 := httptest.NewServer(h1)
	t.Cleanup(tsPod1.Close)

	d.servers = []directory.Server{
		{ID: 0, Name: "pod-0", Hostname: "pod0.local", Enabled: true, IsDefault: true},
		{ID: 1, Name: "pod-1", Hostname: "pod1.local", InternalHTTPURL: tsPod1.URL, Enabled: true},
		{ID: 2, Name: "pod-2", Hostname: "pod2.local", InternalHTTPURL: "http://" + refusingAddr(t), Enabled: true},
	}
	cs := statusClusterStore{fakeDir: d}
	router := cluster.NewRouter(0, false, d, cs, nil)
	srv := NewServer(d, fakePaths{root: t.TempDir()}, []byte("test-secret"))
	srv.SetBridge(podbridge.NewClient(router, secret, nil))
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	sess, _ := loginCookies(t, ts)
	panel := wantBody(t, authedGET(t, ts, "/admin/ui/status/panel", sess), http.StatusOK, "cluster status panel")
	for _, want := range []string{"imap", "pod-1", "remote-imap", "pod-2", "Down"} {
		wantContains(t, panel, want, "cluster status panel renders remote pods")
	}
	resp := authedGET(t, ts, "/admin/status", sess)
	var got []healthResult
	mustNoErr(t, json.NewDecoder(resp.Body).Decode(&got), "decode cluster /admin/status")
	closeBody(t, resp.Body)
	if len(got) < 3 {
		t.Fatalf("len(/admin/status) = %d, want >= 3 (local + pod1 + pod2)", len(got))
	}
}
