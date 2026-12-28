package podbridge

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"hermex/internal/cluster"
	"hermex/internal/directory"
	"hermex/internal/observability"
)

func TestPodBridgePropagatesTraceparentOnRPCAndProxy(t *testing.T) {
	const traceID = "7bf92f3577b34da6a3ce929d0e0e4736"
	const parentSID = "70f067aa0ba902b7"
	const tp = "00-" + traceID + "-" + parentSID + "-00"
	secret := []byte("podbridge-trace-secret")

	var seenRPC, seenProxy, seenStream atomic.Value
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case PathAdminHealth:
			seenRPC.Store(r.Header.Get("traceparent"))
			writeJSONResp(w, map[string]bool{"ok": true})
		case PathAdminImport:
			seenStream.Store(r.Header.Get("traceparent"))
			writeJSONResp(w, ArchiveImportStats{})
		default:
			seenProxy.Store(r.Header.Get("traceparent"))
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer backend.Close()

	dir := newFakeClusterDir(backend.URL)
	router := cluster.NewRouter(0, false, dir, dir, nil)
	cl := NewClient(router, secret, nil)
	ctx := observability.ExtractTraceContext(context.Background(), tp, "pod=0")

	var out map[string]bool
	if err := cl.postNodeJSON(ctx, 1, PathAdminHealth, struct{}{}, &out); err != nil {
		t.Fatalf("postNodeJSON failed: %v", err)
	}
	assertTraceparentHeaderMatches(t, "postNodeJSON", seenRPC.Load(), traceID)

	if _, err := cl.AdminImportStream(ctx, 1, ImportParams{Email: "bob@pod1.test", Format: "mbox"}, bytes.NewReader([]byte("x"))); err != nil {
		t.Fatalf("AdminImportStream failed: %v", err)
	}
	assertTraceparentHeaderMatches(t, "AdminImportStream", seenStream.Load(), traceID)

	req := httptest.NewRequest(http.MethodGet, "/mcp/user", nil).WithContext(ctx)
	req.Header.Set("traceparent", tp)
	rr := httptest.NewRecorder()
	if !cl.ForwardUserHTTP(rr, req, "bob@pod1.test") {
		t.Fatal("ForwardUserHTTP did not proxy remote user")
	}
	assertTraceparentHeaderMatches(t, "ForwardUserHTTP", seenProxy.Load(), traceID)
}

func assertTraceparentHeaderMatches(t *testing.T, label string, raw any, wantTraceID string) {
	t.Helper()
	got, ok := raw.(string)
	if !ok || observability.ParseTraceparentTraceID(got) != wantTraceID {
		t.Fatalf("%s traceparent = %v, want trace_id %q", label, raw, wantTraceID)
	}
}

type fakeBridgeClusterDir struct {
	backendURL string
}

func newFakeClusterDir(backendURL string) *fakeBridgeClusterDir {
	return &fakeBridgeClusterDir{backendURL: backendURL}
}

func (f *fakeBridgeClusterDir) ListServers() ([]directory.Server, error) {
	return []directory.Server{
		{ID: 0, Enabled: true, InternalHTTPURL: "http://127.0.0.1:1"},
		{ID: 1, Enabled: true, InternalHTTPURL: f.backendURL},
	}, nil
}

func (f *fakeBridgeClusterDir) ResolveRoute(email string) (string, int, bool) {
	if email == "bob@pod1.test" {
		return "/mail/bob", 1, true
	}
	return "/mail/local", 0, true
}
