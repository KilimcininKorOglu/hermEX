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
	"hermex/internal/relay"
)

type stubDrainMailq struct {
	stats   relay.QueueSummary
	entries []relay.QueueEntry
	flushed int
}

func (m *stubDrainMailq) List() ([]relay.QueueEntry, error)           { return m.entries, nil }
func (m *stubDrainMailq) ListLane(string) ([]relay.QueueEntry, error) { return m.entries, nil }
func (m *stubDrainMailq) Stats() (relay.QueueSummary, error)          { return m.stats, nil }
func (m *stubDrainMailq) RetryNow(int64) error {
	m.flushed++
	return nil
}
func (m *stubDrainMailq) Reprioritize(int64, int) error { return nil }
func (m *stubDrainMailq) Delete(int64) error            { return nil }

func newPodDrainTestServer(t *testing.T, mq MailQueue) (*Server, *fakeDir, *httptest.Server) {
	t.Helper()
	dir := systemAdminDir()
	dir.servers = []directory.Server{
		{ID: 0, Name: "pod-0", Hostname: "pod0.test", InternalHTTPURL: "https://pod0.test:8080", Enabled: true, IsDefault: true, Weight: 100, DrainState: directory.PodDrainStateActive},
		{ID: 1, Name: "pod-1", Hostname: "pod1.test", InternalHTTPURL: "https://pod1.test:8080", Enabled: true, Weight: 100, DrainState: directory.PodDrainStateActive},
	}
	dir.dagCopies = []directory.DAGStoreCopy{
		{StoreKey: "user:alice@hermex.test", NodeID: 0, StoreKind: directory.DAGStorePrimary, OwnerRef: "alice@hermex.test", Role: directory.DAGRoleActive, CopyStatus: directory.DAGCopyHealthy},
		{StoreKey: "user:alice@hermex.test", NodeID: 1, StoreKind: directory.DAGStorePrimary, OwnerRef: "alice@hermex.test", Role: directory.DAGRolePassive, CopyStatus: directory.DAGCopyHealthy, LagSeconds: 1},
	}
	srv := NewServer(dir, &config.Config{Hostname: "mail.hermex.test"}, []byte("test-secret"))
	srv.drainPollInterval = 15 * time.Millisecond
	srv.SetReplicationEngine(&fakeReplController{})
	if mq != nil {
		srv.mailq = mq
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return srv, dir, ts
}

func TestPodDrainSuccessSwitchoverAndResume(t *testing.T) {
	mq := &stubDrainMailq{stats: relay.QueueSummary{Deferred: 1}, entries: []relay.QueueEntry{{RecipientID: 11}}}
	srv, dir, ts := newPodDrainTestServer(t, mq)
	sess, csrf := loginCookies(t, ts)

	// Unauthenticated request must return 401.
	unauthReq, err := http.NewRequest(http.MethodGet, ts.URL+"/admin/cluster/nodes/0/drain", nil)
	if err != nil {
		t.Fatal(err)
	}
	unauthResp, err := ts.Client().Do(unauthReq)
	if err != nil {
		t.Fatal(err)
	}
	closeCloser(t, "unauth drain", unauthResp.Body)
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth GET status = %d, want 401", unauthResp.StatusCode)
	}

	assertDrainValidationAndSuccess(t, srv, dir, ts, sess, csrf, mq)
}

func assertDrainValidationAndSuccess(t *testing.T, srv *Server, dir *fakeDir, ts *httptest.Server, sess, csrf string, mq *stubDrainMailq) {
	t.Helper()
	wantStatus(t, authedReq(t, ts, http.MethodPost, "/admin/cluster/nodes/bad/drain", sess, csrf, `{}`), http.StatusBadRequest, "bad node id")
	wantStatus(t, authedReq(t, ts, http.MethodPost, "/admin/cluster/nodes/9/drain", sess, csrf, `{}`), http.StatusNotFound, "missing node")

	resp := authedReq(t, ts, http.MethodPost, "/admin/cluster/nodes/0/drain", sess, csrf, `{"reason":"upgrade","timeout_seconds":1,"ignore_deferred_mail":true}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST drain status = %d, want 200", resp.StatusCode)
	}
	var run directory.PodDrainRun
	if err := json.NewDecoder(resp.Body).Decode(&run); err != nil {
		t.Fatal(err)
	}
	closeCloser(t, "drain resp", resp.Body)
	if run.Status != directory.PodDrainStatusCompleted || run.DAGSwitched != 1 || mq.flushed == 0 {
		t.Fatalf("unexpected drain run: %+v flushed=%d", run, mq.flushed)
	}
	if dir.servers[0].DrainState != directory.PodDrainStateMaintenance {
		t.Fatalf("pod 0 drain state = %q, want maintenance", dir.servers[0].DrainState)
	}
	sample, err := srv.measureAlertMetric(context.Background(), observability.MetricPodMaintenanceActive, 300)
	if err != nil || sample.Value != 1 {
		t.Fatalf("pod_maintenance_active = %+v err=%v, want 1", sample, err)
	}

	wantStatus(t, authedReq(t, ts, http.MethodPost, "/admin/cluster/nodes/0/resume", sess, csrf, `{}`), http.StatusOK, "resume pod 0")
	if dir.servers[0].DrainState != directory.PodDrainStateActive {
		t.Fatalf("pod 0 drain state after resume = %q, want active", dir.servers[0].DrainState)
	}
}

func TestPodDrainTimeoutSafeStopAndForce(t *testing.T) {
	mq := &stubDrainMailq{stats: relay.QueueSummary{Pending: 2}}
	srv, dir, ts := newPodDrainTestServer(t, mq)
	sess, csrf := loginCookies(t, ts)

	// Without force, pending relay items cause timeout fail-safe (409) keeping state draining.
	resp := authedReq(t, ts, http.MethodPost, "/admin/cluster/nodes/0/drain", sess, csrf, `{"reason":"patch","timeout_seconds":1}`)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("timeout drain status = %d, want 409", resp.StatusCode)
	}
	closeCloser(t, "timeout resp", resp.Body)
	if dir.servers[0].DrainState != directory.PodDrainStateDraining {
		t.Fatalf("pod 0 drain state after timeout = %q, want draining", dir.servers[0].DrainState)
	}

	// Force overrides timeout and enters maintenance mode.
	forceRun, err := srv.ExecutePodDrain(context.Background(), PodDrainOptions{
		NodeID: 0, Reason: "urgent", Actor: "sys", TimeoutSeconds: 1, Force: true,
	})
	if err != nil || !forceRun.Forced || dir.servers[0].DrainState != directory.PodDrainStateMaintenance {
		t.Fatalf("forced drain = (%+v, %v), state=%q", forceRun, err, dir.servers[0].DrainState)
	}
}
