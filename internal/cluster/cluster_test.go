package cluster

import (
	"bufio"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"hermex/internal/directory"
)

type fakeServerStore struct {
	mu      sync.Mutex
	servers []directory.Server
	routes  map[string]struct {
		dir string
		hs  int
	}
	locked map[string]bool
}

func (f *fakeServerStore) ListServers() ([]directory.Server, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]directory.Server, len(f.servers))
	copy(out, f.servers)
	return out, nil
}

func (f *fakeServerStore) ResolveRoute(addr string) (string, int, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.routes[strings.ToLower(addr)]
	return r.dir, r.hs, ok
}

func TestHeaderAuthRejectsHostileInputs(t *testing.T) {
	secret := []byte("top-secret-cluster-key")
	now := time.Unix(1_700_000_000, 0)

	req := httptest.NewRequest(http.MethodPost, "/", nil)
	if err := StampOutboundHTTP(req, secret, 0, "203.0.113.5:1234", now); err != nil {
		t.Fatalf("StampOutboundHTTP hop 0: %v", err)
	}
	hop, client, ok := InboundHop(req, secret, now.Add(10*time.Second))
	if !ok || hop != 1 || client != "203.0.113.5:1234" {
		t.Fatalf("InboundHop = (%d, %q, %v), want (1, 203.0.113.5:1234, true)", hop, client, ok)
	}
	assertHeaderRejectionCases(t, req, secret, now)
}

func assertHeaderRejectionCases(t *testing.T, req *http.Request, secret []byte, now time.Time) {
	t.Helper()
	if _, _, badSig := InboundHop(req, []byte("wrong-secret"), now); badSig {
		t.Fatal("wrong secret verified token")
	}
	if _, _, expired := InboundHop(req, secret, now.Add(65*time.Second)); expired {
		t.Fatal("expired token verified")
	}
	if err := StampOutboundHTTP(req, secret, MaxHops, "203.0.113.5", now); !errors.Is(err, ErrHopLimitExceeded) {
		t.Fatalf("hop >= MaxHops error = %v, want ErrHopLimitExceeded", err)
	}
	if err := StampOutboundHTTP(req, nil, 0, "1.2.3.4", now); !errors.Is(err, ErrNoInternalSecret) {
		t.Fatalf("empty secret error = %v, want ErrNoInternalSecret", err)
	}
}

func TestProxySASLAuthRejectsHostileInputs(t *testing.T) {
	secret := []byte("top-secret-cluster-key")
	now := time.Unix(1_700_000_000, 0)

	tok, err := EncodeProxySASL(secret, "alice@hermex.test", "198.51.100.7:444", 0, now)
	if err != nil {
		t.Fatalf("EncodeProxySASL: %v", err)
	}
	claims, err := VerifyProxySASL(secret, tok, now.Add(5*time.Second))
	if err != nil {
		t.Fatalf("VerifyProxySASL: %v", err)
	}
	if claims.User != "alice@hermex.test" || claims.Hop != 1 || claims.ClientAddr != "198.51.100.7:444" {
		t.Fatalf("VerifyProxySASL claims = %+v", claims)
	}
	assertProxySASLRejections(t, tok, secret, now)
}

func assertProxySASLRejections(t *testing.T, tok string, secret []byte, now time.Time) {
	t.Helper()
	for _, bad := range []string{"", "not-base64!!!", "YWJjCg=="} {
		if _, err := VerifyProxySASL(secret, bad, now); err == nil {
			t.Errorf("VerifyProxySASL(%q) succeeded, want error", bad)
		}
	}
	if _, err := VerifyProxySASL([]byte("other"), tok, now); err == nil {
		t.Fatal("VerifyProxySASL accepted wrong secret")
	}
	if _, err := VerifyProxySASL(secret, tok, now.Add(65*time.Second)); err == nil {
		t.Fatal("VerifyProxySASL accepted expired SASL token")
	}
}

func TestRouterLocalityDisabledAndEdgeOnly(t *testing.T) {
	store := &fakeServerStore{
		servers: []directory.Server{
			{ID: 0, Name: "primary", InternalHTTPURL: "https://pod0.internal", Enabled: true, IsDefault: true},
			{ID: 1, Name: "pod-1", InternalHTTPURL: "https://pod1.internal", Enabled: true},
			{ID: 2, Name: "pod-2", InternalHTTPURL: "https://pod2.internal", Enabled: false},
		},
		routes: map[string]struct {
			dir string
			hs  int
		}{
			"alice@hermex.test": {dir: "/d/alice", hs: 0},
			"bob@hermex.test":   {dir: "/d/bob", hs: 1},
			"carol@hermex.test": {dir: "/d/carol", hs: 2},
		},
	}

	sym := NewRouter(0, false, store, store, nil)
	assertRouteCase(t, sym, "alice@hermex.test", 0, true, false)
	assertRouteCase(t, sym, "bob@hermex.test", 1, false, true)
	assertRouteCase(t, sym, "carol@hermex.test", 2, false, false)

	edge := NewRouter(0, true, store, store, nil)
	assertRouteCase(t, edge, "alice@hermex.test", 0, false, true)
	if def, ok := edge.DefaultServer(); !ok || def.ID != 0 {
		t.Fatalf("DefaultServer = (%+v, %v)", def, ok)
	}
}

func assertRouteCase(t *testing.T, r *Router, email string, wantNode int, wantLocal, wantHasSrv bool) {
	t.Helper()
	d, ok := r.ResolveUser(email)
	if !ok {
		t.Fatalf("ResolveUser(%q) = false", email)
	}
	if d.NodeID != wantNode || d.Local != wantLocal || d.HasServer != wantHasSrv {
		t.Fatalf("ResolveUser(%q) = %+v, want node=%d local=%v hasSrv=%v", email, d, wantNode, wantLocal, wantHasSrv)
	}
}

func TestSpliceCopiesBidirectionallyAndClosesCleanly(t *testing.T) {
	clientSide, proxyClientConn := net.Pipe()
	proxyUpstreamConn, serverSide := net.Pipe()

	bw := bufio.NewWriter(proxyClientConn)
	done := make(chan struct{})
	go func() {
		Splice(proxyClientConn, bw, bw.Flush, proxyClientConn.Close, proxyUpstreamConn)
		close(done)
	}()

	srvErr := startSpliceEchoPeer(serverSide)
	exchangeSpliceMessages(t, clientSide)

	if err := clientSide.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Fatalf("client close: %v", err)
	}
	if err := <-srvErr; err != nil {
		t.Fatalf("server error: %v", err)
	}
	waitSpliceDone(t, done)
}

func startSpliceEchoPeer(serverSide net.Conn) <-chan error {
	ch := make(chan error, 1)
	go func() {
		buf := make([]byte, 5)
		if _, err := serverSide.Read(buf); err != nil {
			ch <- err
			return
		}
		if string(buf) != "PING\n" {
			ch <- errors.New("unexpected ping")
			return
		}
		if _, err := serverSide.Write([]byte("PONG\n")); err != nil {
			ch <- err
			return
		}
		ch <- serverSide.Close()
	}()
	return ch
}

func exchangeSpliceMessages(t *testing.T, clientSide net.Conn) {
	t.Helper()
	if _, err := clientSide.Write([]byte("PING\n")); err != nil {
		t.Fatalf("client write: %v", err)
	}
	reply := make([]byte, 5)
	if _, err := clientSide.Read(reply); err != nil {
		t.Fatalf("client read: %v", err)
	}
	if string(reply) != "PONG\n" {
		t.Fatalf("reply = %q, want PONG\\n", reply)
	}
}

func waitSpliceDone(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Splice did not return cleanly after peer close")
	}
}

type fakeDomainLookup map[string]int

func (f fakeDomainLookup) DomainHomeserver(domain string) (int, bool, error) {
	hs, ok := f[domain]
	return hs, ok, nil
}

func TestRouterResolveDomainAndEnabledServers(t *testing.T) {
	src := &fakeServerStore{servers: []directory.Server{
		{ID: 3, Name: "pod3", Enabled: true, InternalHTTPURL: "https://pod3:8080"},
		{ID: 1, Name: "pod1", Enabled: false, InternalHTTPURL: "https://pod1:8080"},
		{ID: 0, Name: "pod0", Enabled: true, InternalHTTPURL: "https://pod0:8080"},
	}}
	r := NewRouter(0, false, src, src, nil)
	r.SetDomainLookup(fakeDomainLookup{"local.test": 0, "remote.test": 3})

	enabled := r.EnabledServers()
	if len(enabled) != 2 || enabled[0].ID != 0 || enabled[1].ID != 3 {
		t.Fatalf("EnabledServers = %+v, want IDs [0, 3]", enabled)
	}
	assertDomainRoute(t, r, "local.test", 0, true, false)
	assertDomainRoute(t, r, "remote.test", 3, false, true)
	if _, ok := r.ResolveDomain("missing.test"); ok {
		t.Fatal("ResolveDomain(missing.test) = true, want false")
	}
}

func assertDomainRoute(t *testing.T, r *Router, domain string, wantNode int, wantLocal, wantHasSrv bool) {
	t.Helper()
	dec, ok := r.ResolveDomain(domain)
	if !ok || dec.Local != wantLocal || dec.NodeID != wantNode || dec.HasServer != wantHasSrv {
		t.Fatalf("ResolveDomain(%s) = (%+v, %v), want node=%d local=%v hasSrv=%v", domain, dec, ok, wantNode, wantLocal, wantHasSrv)
	}
}

func (f *fakeServerStore) IsMailboxLocked(email string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.locked[strings.ToLower(strings.TrimSpace(email))], nil
}

func TestRouterIsMailboxLocked(t *testing.T) {
	src := &fakeServerStore{locked: map[string]bool{"moving@cluster.test": true}}
	r := NewRouter(0, false, src, src, nil)
	if !r.IsMailboxLocked("Moving@cluster.test") {
		t.Fatal("IsMailboxLocked = false, want true")
	}
	if r.IsMailboxLocked("free@cluster.test") {
		t.Fatal("IsMailboxLocked(free) = true, want false")
	}
}

func TestRouterDrainStateAndMaintenanceBehavior(t *testing.T) {
	src := &fakeServerStore{
		servers: []directory.Server{
			{ID: 0, Name: "pod-0", InternalHTTPURL: "https://pod0:8080", Enabled: true, IsDefault: true, Weight: 100, DrainState: directory.PodDrainStateDraining},
			{ID: 1, Name: "pod-1", InternalHTTPURL: "https://pod1:8080", Enabled: true, Weight: 100, DrainState: directory.PodDrainStateActive},
			{ID: 2, Name: "pod-2", InternalHTTPURL: "https://pod2:8080", Enabled: true, Weight: 100, DrainState: directory.PodDrainStateMaintenance},
		},
		routes: map[string]struct {
			dir string
			hs  int
		}{
			"u1@cluster.test": {dir: "/d/u1", hs: 1},
			"u2@cluster.test": {dir: "/d/u2", hs: 2},
		},
	}
	r := NewRouter(0, false, src, src, nil)
	if !r.IsLocalDrainingOrMaintenance() || r.IsLocalMaintenance() {
		t.Fatalf("unexpected local drain flags for state=%q", r.LocalDrainState())
	}
	def, ok := r.DefaultServer()
	if !ok || def.ID != 1 {
		t.Fatalf("DefaultServer during pod-0 drain = (%+v, %v), want pod 1", def, ok)
	}
	if r.IsNodeRoutable(2) {
		t.Fatal("expected maintenance node 2 not routable")
	}
	dec, found := r.ResolveUser("u2@cluster.test")
	if !found || !dec.NodeMaintenance || !dec.NodeUnhealthy {
		t.Fatalf("ResolveUser(u2 on maintenance pod) = (%+v, %v)", dec, found)
	}
	plan := ComputeRebalancePlan(src.servers, []directory.NodeMailboxUser{
		{Username: "u0@cluster.test", Homeserver: 0},
		{Username: "u1@cluster.test", Homeserver: 1},
		{Username: "u2@cluster.test", Homeserver: 2},
	}, nil, 10)
	if plan.EligibleNodes != 1 {
		t.Fatalf("rebalance EligibleNodes = %d, want 1 (only active pod 1)", plan.EligibleNodes)
	}
}
