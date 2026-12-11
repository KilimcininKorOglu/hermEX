package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func TestDAGPolicyAndActionsLifecycle(t *testing.T) {
	d := newClusterHATestFakeDir()
	srv := NewServer(d, fakePaths{}, []byte("test-secret"))
	repl := &fakeReplController{}
	srv.SetReplicationEngine(repl)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	sess, csrf := loginCookies(t, ts)
	assertDAGPolicyCRUD(t, ts, repl, sess, csrf)
	assertDAGCopyMutations(t, ts, repl, sess, csrf)
	delPol := newClusterHARequest(t, ts, "DELETE", "/admin/dag/policies/1", sess, csrf, "")
	closeBody(t, delPol.Body)
	if delPol.StatusCode != http.StatusNoContent {
		t.Fatalf("delete dag policy = %d, want 204", delPol.StatusCode)
	}
}

func assertDAGPolicyCRUD(t *testing.T, ts *httptest.Server, repl *fakeReplController, sess, csrf string) {
	t.Helper()
	badPol := newClusterHARequest(t, ts, "POST", "/admin/dag/policies", sess, csrf, `{"name":"","scope_type":"global","copy_count":1}`)
	closeBody(t, badPol.Body)
	if badPol.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid dag policy = %d, want 400", badPol.StatusCode)
	}
	createPol := newClusterHARequest(t, ts, "POST", "/admin/dag/policies", sess, csrf, `{
		"name":"default-dag",
		"scope_type":"global",
		"copy_count":2,
		"sync_interval_seconds":30,
		"target_nodes":[0,1]
	}`)
	polBody := wantBody(t, createPol, http.StatusCreated, "create dag policy")
	var pol directory.DAGPolicy
	mustNoErr(t, json.Unmarshal([]byte(polBody), &pol), "decode dag policy")
	if pol.ID <= 0 || repl.reconcileCalls == 0 {
		t.Fatalf("unexpected policy or missing reconcile: %+v calls=%d", pol, repl.reconcileCalls)
	}
}

func assertDAGCopyMutations(t *testing.T, ts *httptest.Server, repl *fakeReplController, sess, csrf string) {
	t.Helper()
	syncResp := newClusterHARequest(t, ts, "POST", "/admin/dag/copies/sync", sess, csrf, `{"store_key":"user:u1@hermex.test","target_node":1}`)
	if !strings.Contains(wantBody(t, syncResp, http.StatusOK, "dag sync"), "synced_cn") {
		t.Fatal("missing synced_cn")
	}
	swResp := newClusterHARequest(t, ts, "POST", "/admin/dag/copies/switchover", sess, csrf, `{"store_key":"user:u1@hermex.test","target_node":1}`)
	if !strings.Contains(wantBody(t, swResp, http.StatusOK, "dag switchover"), "switchover") {
		t.Fatal("missing switchover action")
	}
	foResp := newClusterHARequest(t, ts, "POST", "/admin/dag/copies/failover", sess, csrf, `{"store_key":"user:u1@hermex.test","target_node":1,"force":true}`)
	if !strings.Contains(wantBody(t, foResp, http.StatusOK, "dag failover"), "failover") {
		t.Fatal("missing failover action")
	}
	rsResp := newClusterHARequest(t, ts, "POST", "/admin/dag/copies/reseed", sess, csrf, `{"store_key":"user:u1@hermex.test","target_node":1}`)
	if !strings.Contains(wantBody(t, rsResp, http.StatusOK, "dag reseed"), "synced_cn") {
		t.Fatal("missing synced_cn on reseed")
	}
	if repl.syncCalls != 1 || repl.switchCalls != 1 || repl.failoverCalls != 1 || repl.reseedCalls != 1 {
		t.Fatalf("unexpected repl call counts: %+v", repl)
	}
}

func TestDAGNilEngineAndValidationFailures(t *testing.T) {
	d := newClusterHATestFakeDir()
	ts := adminServer(t, d)
	sess, csrf := loginCookies(t, ts)

	syncResp := newClusterHARequest(t, ts, "POST", "/admin/dag/copies/sync", sess, csrf, `{"store_key":"user:u1@hermex.test"}`)
	closeBody(t, syncResp.Body)
	if syncResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("sync without engine = %d, want 503", syncResp.StatusCode)
	}

	srv := NewServer(d, fakePaths{}, []byte("test-secret"))
	srv.SetReplicationEngine(&fakeReplController{})
	tsWithEngine := httptest.NewServer(srv.Handler())
	t.Cleanup(tsWithEngine.Close)
	sess2, csrf2 := loginCookies(t, tsWithEngine)

	badKey := newClusterHARequest(t, tsWithEngine, "POST", "/admin/dag/copies/sync", sess2, csrf2, `{"store_key":"invalid-key"}`)
	closeBody(t, badKey.Body)
	if badKey.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid store_key sync = %d, want 400", badKey.StatusCode)
	}

	badLim := newClusterHARequest(t, tsWithEngine, "GET", "/admin/dag/events?limit=abc", sess2, "", "")
	closeBody(t, badLim.Body)
	if badLim.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid events limit = %d, want 400", badLim.StatusCode)
	}
}
