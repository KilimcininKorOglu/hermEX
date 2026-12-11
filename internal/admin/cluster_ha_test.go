package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/cluster"
	"hermex/internal/directory"
)

type fakeReplController struct {
	reconcileCalls int
	syncCalls      int
	lastSyncKey    string
	switchCalls    int
	failoverCalls  int
	reseedCalls    int
}

func (f *fakeReplController) ReconcileCopies(context.Context) error {
	f.reconcileCalls++
	return nil
}

func (f *fakeReplController) SyncStoreCopies(ctx context.Context, storeKey string, targetNode int, forceSeed bool) (uint64, uint64, error) {
	if ctx.Err() != nil {
		return 0, 0, ctx.Err()
	}
	f.syncCalls++
	f.lastSyncKey = storeKey
	if targetNode == 99 && forceSeed {
		return 42, 1024, nil
	}
	return 10, 512, nil
}

func (f *fakeReplController) Switchover(ctx context.Context, storeKey string, targetNode int, actor string) (directory.DAGFailoverEvent, error) {
	if ctx.Err() != nil {
		return directory.DAGFailoverEvent{}, ctx.Err()
	}
	f.switchCalls++
	return directory.DAGFailoverEvent{
		StoreKey:      storeKey,
		Action:        "switchover",
		FromNode:      0,
		ToNode:        targetNode,
		OldGeneration: 1,
		NewGeneration: 2,
		Actor:         actor,
	}, nil
}

func (f *fakeReplController) Failover(ctx context.Context, storeKey string, targetNode int, force bool, reason, actor string) (directory.DAGFailoverEvent, error) {
	if ctx.Err() != nil {
		return directory.DAGFailoverEvent{}, ctx.Err()
	}
	f.failoverCalls++
	return directory.DAGFailoverEvent{
		StoreKey:      storeKey,
		Action:        "failover",
		FromNode:      0,
		ToNode:        targetNode,
		OldGeneration: 2,
		NewGeneration: 3,
		Reason:        reason,
		Actor:         actor,
	}, nil
}

func (f *fakeReplController) Reseed(ctx context.Context, storeKey string, targetNode int, actor string) (uint64, error) {
	if ctx.Err() != nil || targetNode < 0 || actor == "" {
		return 0, context.Canceled
	}
	f.reseedCalls++
	f.lastSyncKey = storeKey
	return 77, nil
}

func newClusterHARequest(t *testing.T, ts *httptest.Server, method, path, sess, csrf, body string) *http.Response {
	t.Helper()
	var rdr *strings.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	var req *http.Request
	if rdr != nil {
		req = newRequest(t, method, ts.URL+path, rdr)
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = newRequest(t, method, ts.URL+path, nil)
	}
	if sess != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sess})
	}
	if csrf != "" {
		req.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrf})
		req.Header.Set("X-CSRF-Token", csrf)
	}
	resp, err := http.DefaultClient.Do(req)
	mustNoErr(t, err, method+" "+path)
	return resp
}

func newClusterHATestFakeDir() *fakeDir {
	return &fakeDir{
		authOK: true,
		uid:    7,
		roles:  []directory.AdminRole{{Role: directory.AdminSystem}},
		servers: []directory.Server{
			{ID: 0, Name: "pod-0", Enabled: true, Weight: 100},
			{ID: 1, Name: "pod-1", Enabled: true, Weight: 100, InternalHTTPURL: "http://127.0.0.1:19999"},
		},
		users: []directory.UserInfo{
			{ID: 1, Username: "u1@hermex.test", DomainID: 1, Homeserver: 0},
			{ID: 2, Username: "u2@hermex.test", DomainID: 1, Homeserver: 0},
			{ID: 3, Username: "u3@hermex.test", DomainID: 1, Homeserver: 0},
			{ID: 4, Username: "u4@hermex.test", DomainID: 1, Homeserver: 0},
		},
		domains: []directory.DomainInfo{{ID: 1, Name: "hermex.test"}},
	}
}

func TestClusterHASettingsAndRBAC(t *testing.T) {
	d := newClusterHATestFakeDir()
	ts := adminServer(t, d)

	unauth := newClusterHARequest(t, ts, "GET", "/admin/cluster/ha-settings", "", "", "")
	closeBody(t, unauth.Body)
	if unauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET ha-settings = %d, want 401", unauth.StatusCode)
	}

	roDir := newClusterHATestFakeDir()
	roDir.roles = nil
	roDir.perms = []directory.Permission{{Name: directory.PermSystemAdminRO, Params: ""}}
	roTS := adminServer(t, roDir)
	roSess, roCSRF := loginCookies(t, roTS)
	roGet := newClusterHARequest(t, roTS, "GET", "/admin/cluster/ha-settings", roSess, "", "")
	closeBody(t, roGet.Body)
	if roGet.StatusCode != http.StatusOK {
		t.Fatalf("SystemAdminRO GET ha-settings = %d, want 200", roGet.StatusCode)
	}
	roPut := newClusterHARequest(t, roTS, "PUT", "/admin/cluster/ha-settings", roSess, roCSRF, `{"probe_interval_seconds":15}`)
	closeBody(t, roPut.Body)
	if roPut.StatusCode != http.StatusForbidden {
		t.Fatalf("SystemAdminRO PUT ha-settings = %d, want 403", roPut.StatusCode)
	}

	sess, csrf := loginCookies(t, ts)
	badPut := newClusterHARequest(t, ts, "PUT", "/admin/cluster/ha-settings", sess, csrf, `{"probe_interval_seconds":9999}`)
	closeBody(t, badPut.Body)
	if badPut.StatusCode != http.StatusBadRequest {
		t.Fatalf("out-of-range PUT ha-settings = %d, want 400", badPut.StatusCode)
	}

	okPut := newClusterHARequest(t, ts, "PUT", "/admin/cluster/ha-settings", sess, csrf, `{"probe_interval_seconds":15,"auto_failover_enabled":true}`)
	body := wantBody(t, okPut, http.StatusOK, "update ha-settings")
	var got directory.ClusterHASettings
	mustNoErr(t, json.Unmarshal([]byte(body), &got), "decode ha-settings")
	if got.ProbeIntervalSeconds != 15 || !got.AutoFailoverEnabled {
		t.Fatalf("unexpected updated settings: %+v", got)
	}
}

func TestClusterHealthResetAndRebalance(t *testing.T) {
	ts := setupClusterHealthRouterServer(t)
	sess, csrf := loginCookies(t, ts)
	assertResetCircuitFlow(t, ts, sess, csrf)
	assertRebalancePlanAndExecFlow(t, ts, sess, csrf)
}

func setupClusterHealthRouterServer(t *testing.T) *httptest.Server {
	t.Helper()
	d := newClusterHATestFakeDir()
	d.nodeHealth = map[int]directory.ClusterNodeHealth{
		1: {NodeID: 1, State: cluster.HealthOpen, ConsecutiveFailures: 3, LastError: "dial timeout"},
	}
	d.pendingUndoCount = 4
	d.knownUsers = map[string]directory.UserDetail{
		"u1@hermex.test": {ID: 1, Username: "u1@hermex.test", DomainID: 1, Homeserver: 0, Maildir: "/data/u1"},
		"u2@hermex.test": {ID: 2, Username: "u2@hermex.test", DomainID: 1, Homeserver: 0, Maildir: "/data/u2"},
		"u3@hermex.test": {ID: 3, Username: "u3@hermex.test", DomainID: 1, Homeserver: 0, Maildir: "/data/u3"},
		"u4@hermex.test": {ID: 4, Username: "u4@hermex.test", DomainID: 1, Homeserver: 0, Maildir: "/data/u4"},
	}
	router := cluster.NewRouter(0, false, d, nil, nil)
	router.SetProbeFunc(func(ctx context.Context, srv directory.Server, secret []byte) cluster.ProbeResult {
		if ctx.Err() != nil || srv.ID < 0 || len(secret) == 0 {
			return cluster.ProbeResult{Err: "invalid probe"}
		}
		return cluster.ProbeResult{OK: true, LatencyMS: 3}
	})
	router.SetHealthProber([]byte("0123456789abcdef0123456789abcdef"), d)
	srv := NewServer(d, fakePaths{}, []byte("test-secret"))
	srv.SetClusterRouter(router)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts
}

func assertResetCircuitFlow(t *testing.T, ts *httptest.Server, sess, csrf string) {
	t.Helper()
	resetBad := newClusterHARequest(t, ts, "POST", "/admin/cluster/nodes/999/reset-circuit", sess, csrf, "")
	closeBody(t, resetBad.Body)
	if resetBad.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid node id reset = %d, want 400", resetBad.StatusCode)
	}
	resetOK := newClusterHARequest(t, ts, "POST", "/admin/cluster/nodes/1/reset-circuit", sess, csrf, "")
	resetBody := wantBody(t, resetOK, http.StatusOK, "reset-circuit")
	if !strings.Contains(resetBody, `"healthy"`) {
		t.Fatalf("unexpected reset response: %s", resetBody)
	}
}

func assertRebalancePlanAndExecFlow(t *testing.T, ts *httptest.Server, sess, csrf string) {
	t.Helper()
	planResp := newClusterHARequest(t, ts, "GET", "/admin/cluster/rebalance/plan", sess, "", "")
	planBody := wantBody(t, planResp, http.StatusOK, "rebalance-plan")
	var plan clusterRebalancePlanResp
	mustNoErr(t, json.Unmarshal([]byte(planBody), &plan), "decode rebalance plan")
	if plan.PendingUndoSends != 4 || !plan.Plan.NeedsRebalance || len(plan.Plan.Moves) == 0 {
		t.Fatalf("unexpected rebalance plan: %+v", plan)
	}
	execResp := newClusterHARequest(t, ts, "POST", "/admin/cluster/rebalance/execute", sess, csrf, `{"max_moves":1}`)
	execBody := wantBody(t, execResp, http.StatusOK, "rebalance-execute")
	var execOut clusterRebalanceExecResp
	mustNoErr(t, json.Unmarshal([]byte(execBody), &execOut), "decode rebalance exec")
	if len(execOut.QueuedJobs) != 1 || execOut.QueuedJobs[0].Kind != directory.MigrationKindPodMove {
		t.Fatalf("expected 1 queued pod_move job, got %+v", execOut.QueuedJobs)
	}
}

func TestClusterHAMetricsAndUIRender(t *testing.T) {
	d := newClusterHATestFakeDir()
	d.pendingUndoCount = 2
	d.obsSettings = &directory.ObservabilitySettings{MetricsEnabled: true}
	d.dagCopies = []directory.DAGStoreCopy{
		{StoreKey: "user:u1@hermex.test", NodeID: 0, Role: directory.DAGRoleActive, CopyStatus: directory.DAGCopyHealthy},
		{StoreKey: "user:u1@hermex.test", NodeID: 1, Role: directory.DAGRolePassive, CopyStatus: directory.DAGCopyHealthy, LagSeconds: 7},
	}
	ts := adminServer(t, d)
	sess, csrf := loginCookies(t, ts)
	if csrf == "" {
		t.Fatal("expected non-empty CSRF token")
	}

	metricsResp := newClusterHARequest(t, ts, "GET", "/admin/metrics", sess, "", "")
	metricsBody := wantBody(t, metricsResp, http.StatusOK, "metrics")
	wants := []string{
		"hermex_undo_send_pending",
		"hermex_cluster_node_circuit_state",
		"hermex_dag_copies_total",
		"hermex_dag_max_lag_seconds",
	}
	for i := range wants {
		if !strings.Contains(metricsBody, wants[i]) {
			t.Fatalf("metrics output missing %s:\n%s", wants[i], metricsBody)
		}
	}

	uiResp := newClusterHARequest(t, ts, "GET", "/admin/ui/servers", sess, "", "")
	uiBody := wantBody(t, uiResp, http.StatusOK, "ui servers")
	if !strings.Contains(uiBody, "Cluster Health") || !strings.Contains(uiBody, "user:u1@hermex.test") {
		t.Fatalf("ui/servers missing cluster HA / DAG sections")
	}
}
