package podbridge

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"hermex/internal/cluster"
	"hermex/internal/directory"
)

func TestAdminReloadRPCAndAuthRejection(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	called := ""
	h := NewHandler(HandlerConfig{
		NodeID: 1,
		Secret: secret,
		ReloadConfig: func(_ context.Context, reason string) (ReloadResp, error) {
			called = reason
			return ReloadResp{
				Epoch:       7,
				LogLevel:    "warn",
				ChangedSafe: []string{"log_level"},
			}, nil
		},
	})
	ts := httptest.NewTLSServer(h)
	defer ts.Close()

	// Unauthenticated request must fail closed.
	req, err := http.NewRequest(http.MethodPost, ts.URL+PathAdminReload, http.NoBody)
	if err != nil {
		t.Fatalf("new req: %v", err)
	}
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("do unauth: %v", err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatalf("close body: %v", err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unauth status = %d, want 403", resp.StatusCode)
	}

	router := cluster.NewRouter(0, false, bridgeServerSource{srv: []directory.Server{
		{ID: 1, Name: "pod1", Enabled: true, InternalHTTPURL: ts.URL},
	}}, bridgeAccounts{}, nil)
	client := NewClient(router, secret, nil)
	got, err := client.AdminReload(context.Background(), 1, "test-reason")
	if err != nil {
		t.Fatalf("AdminReload: %v", err)
	}
	if called != "test-reason" || got.NodeID != 1 || got.Epoch != 7 || got.LogLevel != "warn" {
		t.Fatalf("unexpected reload resp: called=%q got=%+v", called, got)
	}
}
