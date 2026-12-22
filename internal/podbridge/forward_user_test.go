package podbridge

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hermex/internal/cluster"
	"hermex/internal/directory"
)

type stubForwardDir struct {
	servers []directory.Server
	routes  map[string]int
}

func (s stubForwardDir) ListServers() ([]directory.Server, error) {
	return s.servers, nil
}

func (s stubForwardDir) ResolveRoute(address string) (string, int, bool) {
	nodeID, ok := s.routes[strings.ToLower(address)]
	if !ok {
		return "", 0, false
	}
	return "/var/lib/hermex/mail/user/test", nodeID, true
}

func TestForwardUserHTTPSignedProxyAndLoopGuard(t *testing.T) {
	secret := []byte("cluster-forward-test-secret-0123")
	var gotAuth string
	var gotHop int
	var gotTrusted bool

	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		inHop, clientAddr, trusted := cluster.InboundHop(r, secret, time.Now())
		gotHop = inHop
		gotTrusted = trusted && clientAddr != ""
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if _, err := io.WriteString(w, `{"ok":true}`); err != nil {
			t.Errorf("write peer response: %v", err)
		}
	}))
	defer peer.Close()

	dir := stubForwardDir{
		servers: []directory.Server{
			{ID: 0, Name: "pod0", InternalHTTPURL: peer.URL, Enabled: true},
			{ID: 1, Name: "pod1", InternalHTTPURL: "http://127.0.0.1:1", Enabled: true},
		},
		routes: map[string]int{
			"alice@umcp.test": 0,
			"local@umcp.test": 1,
		},
	}
	router := cluster.NewRouter(1, false, dir, dir, nil)
	client := NewClient(router, secret, nil)

	localRec := httptest.NewRecorder()
	localReq := httptest.NewRequest(http.MethodPost, "/mcp/user", nil)
	if client.ForwardUserHTTP(localRec, localReq, "local@umcp.test") {
		t.Fatal("local user should not be forwarded")
	}

	remRec := httptest.NewRecorder()
	remReq := httptest.NewRequest(http.MethodPost, "/mcp/user", strings.NewReader(`{"id":1}`))
	remReq.Host = "mail.umcp.test"
	remReq.Header.Set("Authorization", "Bearer hxumcp_test_tok")
	if !client.ForwardUserHTTP(remRec, remReq, "alice@umcp.test") {
		t.Fatal("remote user was not forwarded")
	}
	if remRec.Code != http.StatusOK || gotAuth != "Bearer hxumcp_test_tok" || !gotTrusted || gotHop != 1 {
		t.Fatalf("unexpected forward result: code=%d auth=%q trusted=%v hop=%d", remRec.Code, gotAuth, gotTrusted, gotHop)
	}
	assertForwardUserLoopGuard(t, client, secret)
}

func assertForwardUserLoopGuard(t *testing.T, client *Client, secret []byte) {
	t.Helper()
	loopRec := httptest.NewRecorder()
	loopReq := httptest.NewRequest(http.MethodPost, "/mcp/user", nil)
	if err := cluster.StampOutboundHTTP(loopReq, secret, cluster.MaxHops-1, "198.51.100.1", time.Now()); err != nil {
		t.Fatal(err)
	}
	if !client.ForwardUserHTTP(loopRec, loopReq, "alice@umcp.test") || loopRec.Code != http.StatusLoopDetected {
		t.Fatalf("expected 508 Loop Detected, got %d", loopRec.Code)
	}
}
