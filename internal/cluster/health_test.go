package cluster

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"hermex/internal/directory"
)

type fakeHealthStore struct {
	mu      sync.Mutex
	cfg     directory.ClusterHASettings
	records map[int]directory.ClusterNodeHealth
}

func (f *fakeHealthStore) GetClusterHASettings() (directory.ClusterHASettings, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cfg, nil
}

func (f *fakeHealthStore) UpsertClusterNodeHealth(h directory.ClusterNodeHealth) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.records == nil {
		f.records = make(map[int]directory.ClusterNodeHealth)
	}
	f.records[h.NodeID] = h
	return nil
}

func (f *fakeHealthStore) ListClusterNodeHealth() ([]directory.ClusterNodeHealth, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]directory.ClusterNodeHealth, 0, len(f.records))
	for _, v := range f.records {
		out = append(out, v)
	}
	return out, nil
}

func TestCircuitBreakerTransitionsAndHybridFailover(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	r := newCircuitBreakerTestRouter(&now)

	r.RecordNodeFailure(1, "timeout")
	if !r.IsNodeRoutable(1) {
		t.Fatal("node 1 should stay routable after 1st failure when threshold=2")
	}
	r.RecordNodeFailure(1, "conn refused")
	if r.IsNodeRoutable(1) {
		t.Fatal("node 1 should be non-routable when circuit is open")
	}

	assertHybridFailoverResolution(t, r)
	now = now.Add(25 * time.Second)
	assertHalfOpenRecovery(t, r)
}

func newCircuitBreakerTestRouter(nowPtr *time.Time) *Router {
	hStore := &fakeHealthStore{cfg: directory.ClusterHASettings{
		ProbeIntervalSeconds:    5,
		ProbeTimeoutMS:          1000,
		FailureThreshold:        2,
		RecoveryCooldownSeconds: 20,
		HalfOpenMaxProbes:       2,
		AutoFailoverEnabled:     true,
		MaxFailoverLagSeconds:   60,
	}}
	sStore := &fakeServerStore{
		servers: []directory.Server{
			{ID: 0, Name: "pod0", InternalHTTPURL: "https://pod0.internal", Enabled: true, IsDefault: true},
			{ID: 1, Name: "pod1", InternalHTTPURL: "https://pod1.internal", Enabled: true},
			{ID: 2, Name: "pod2", InternalHTTPURL: "https://pod2.internal", Enabled: true},
		},
		routes: map[string]struct {
			dir string
			hs  int
		}{
			"alice@hermex.test": {dir: "/d/alice", hs: 1},
		},
	}
	r := NewRouter(0, true, sStore, sStore, nil)
	r.nowFn = func() time.Time { return *nowPtr }
	r.SetHealthProber([]byte("sec"), hStore)
	return r
}

func assertHybridFailoverResolution(t *testing.T, r *Router) {
	t.Helper()
	dec, ok := r.ResolveUser("alice@hermex.test")
	if !ok || !dec.NodeUnhealthy || dec.HasServer {
		t.Fatalf("expected NodeUnhealthy=true HasServer=false, got %+v ok=%v", dec, ok)
	}
	r.SetFailoverHandler(func(_ context.Context, _ string, _ string, _ string, deadNodeID int) (int, bool) {
		if deadNodeID != 1 {
			return 0, false
		}
		return 2, true
	})
	decFailover, ok := r.ResolveUser("alice@hermex.test")
	if !ok || decFailover.NodeID != 2 || !decFailover.FailoverApplied || !decFailover.HasServer || decFailover.NodeUnhealthy {
		t.Fatalf("expected hybrid failover to node 2, got %+v ok=%v", decFailover, ok)
	}
}

func assertHalfOpenRecovery(t *testing.T, r *Router) {
	t.Helper()
	if !r.IsNodeRoutable(1) {
		t.Fatal("expected node 1 to enter half_open after cooldown")
	}
	r.RecordNodeSuccess(1, 5, false)
	snaps := r.NodeHealthSnapshots()
	if snaps[1].State != HealthHalfOpen {
		t.Fatalf("expected half_open after 1/2 successes, got %s", snaps[1].State)
	}
	r.RecordNodeSuccess(1, 4, false)
	snaps = r.NodeHealthSnapshots()
	if snaps[1].State != HealthHealthy || snaps[1].ConsecutiveFailures != 0 {
		t.Fatalf("expected healthy reset after 2/2 successes, got %+v", snaps[1])
	}
}

func TestDefaultProbeHTTPDegradedAndDefaultServerFallback(t *testing.T) {
	var hitCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(podNonceHeader) == "" {
			http.Error(w, "missing nonce", http.StatusForbidden)
			return
		}
		hitCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]any{
			"node_id": 1,
			"results": []map[string]string{
				{"name": "mta", "status": "Up"},
				{"name": "imap", "status": "Degraded"},
			},
		}); err != nil {
			t.Fatalf("encode health resp: %v", err)
		}
	}))
	defer srv.Close()

	sStore := &fakeServerStore{
		servers: []directory.Server{
			{ID: 0, Name: "pod0", InternalHTTPURL: "https://dead.local", Enabled: true, IsDefault: true},
			{ID: 1, Name: "pod1", InternalHTTPURL: srv.URL, Enabled: true},
		},
	}
	hStore := &fakeHealthStore{cfg: directory.DefaultClusterHASettings()}
	r := NewRouter(99, true, sStore, sStore, nil)
	r.SetHealthProber([]byte("0123456789abcdef"), hStore)

	res := r.ProbeNode(context.Background(), sStore.servers[1])
	if !res.OK || !res.Degraded || hitCount.Load() != 1 {
		t.Fatalf("expected OK+Degraded HTTP probe result, got %+v hits=%d", res, hitCount.Load())
	}

	// Open circuit on default node 0 -> DefaultServer must fall back to node 1.
	for i := 0; i < 3; i++ {
		r.RecordNodeFailure(0, "down")
	}
	def, ok := r.DefaultServer()
	if !ok || def.ID != 1 {
		t.Fatalf("DefaultServer fallback = (%+v, %v), want node 1", def, ok)
	}
}
