package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
)

type bearerTransport struct {
	token string
	base  http.RoundTripper
}

func (b bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	clone := r.Clone(r.Context())
	if b.token != "" {
		clone.Header.Set("Authorization", "Bearer "+b.token)
	}
	return b.base.RoundTrip(clone)
}

func connectMCPClient(t *testing.T, url, token string) *mcp.ClientSession {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "test-harness", Version: "1.0.0"}, nil)
	tr := &mcp.StreamableClientTransport{
		Endpoint:             url,
		DisableStandaloneSSE: true,
		HTTPClient: &http.Client{
			Transport: bearerTransport{token: token, base: http.DefaultTransport},
		},
	}
	sess, err := client.Connect(context.Background(), tr, nil)
	if err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	t.Cleanup(func() {
		if cErr := sess.Close(); cErr != nil {
			t.Logf("close client session: %v", cErr)
		}
	})
	return sess
}

func hasTool(tools []*mcp.Tool, name string) bool {
	for _, tl := range tools {
		if tl.Name == name {
			return true
		}
	}
	return false
}

func newTestMCPHarness(t *testing.T) (*mcpFakeDir, *httptest.Server, *bool) {
	t.Helper()
	dir := newMCPFakeDir()
	dir.userByID[10] = []directory.Permission{{Name: directory.PermSystemAdmin}}
	dir.userByID[20] = []directory.Permission{{Name: directory.PermDomainAdmin, Params: "1"}}

	srv := NewServer(dir, fakePaths{root: t.TempDir()}, []byte("test-secret"))
	ensureCalled := false
	srv.SetOperatorHooks(OperatorHooks{
		EnsureSchema: func() error {
			ensureCalled = true
			return nil
		},
		ExportDKIM: func(domain string) (string, error) {
			return "PEM-" + domain, nil
		},
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return dir, ts, &ensureCalled
}

func TestMCPUnauthenticatedRejected(t *testing.T) {
	_, ts, _ := newTestMCPHarness(t)
	resp, err := http.Post(ts.URL+"/admin/mcp", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("http.Post unauth: %v", err)
	}
	if cErr := resp.Body.Close(); cErr != nil {
		t.Fatalf("close body: %v", cErr)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing bearer token, got %d", resp.StatusCode)
	}
}

func TestMCPReadOnlySystemAdmin(t *testing.T) {
	dir, ts, _ := newTestMCPHarness(t)
	tok, _, err := dir.CreateMCPToken(10, "SysRead", directory.MCPScopeRead, 0)
	if err != nil {
		t.Fatalf("CreateMCPToken sysRead: %v", err)
	}
	sess := connectMCPClient(t, ts.URL+"/admin/mcp", tok)
	listRes, err := sess.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListTools read: %v", err)
	}
	if !hasTool(listRes.Tools, "list_domains") || hasTool(listRes.Tools, "create_domain") || hasTool(listRes.Tools, "ensure_schema") {
		t.Fatalf("unexpected read-only tool visibility")
	}
	callRes, err := sess.CallTool(context.Background(), &mcp.CallToolParams{Name: "list_domains"})
	if err != nil || callRes.IsError {
		t.Fatalf("list_domains failed: err=%v res=%+v", err, callRes)
	}
}

func TestMCPDomainAdminIsolation(t *testing.T) {
	dir, ts, _ := newTestMCPHarness(t)
	tok, _, err := dir.CreateMCPToken(20, "DomRW", directory.MCPScopeReadWrite, 0)
	if err != nil {
		t.Fatalf("CreateMCPToken domRW: %v", err)
	}
	sess := connectMCPClient(t, ts.URL+"/admin/mcp", tok)
	domList, err := sess.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListTools dom: %v", err)
	}
	if hasTool(domList.Tools, "create_domain") || hasTool(domList.Tools, "export_dkim") || !hasTool(domList.Tools, "show_user") {
		t.Fatalf("unexpected domain-admin tool visibility")
	}
	inScopeRes, err := sess.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "show_user",
		Arguments: map[string]any{"email": "dom@acme.test"},
	})
	if err != nil || inScopeRes.IsError {
		t.Fatalf("show_user in-scope failed: err=%v res=%+v", err, inScopeRes)
	}
	outScopeRes, err := sess.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "show_user",
		Arguments: map[string]any{"email": "bob@other.test"},
	})
	if err != nil || !outScopeRes.IsError {
		t.Fatalf("expected out-of-scope show_user to fail, err=%v res=%+v", err, outScopeRes)
	}
}

func TestMCPOperatorHooks(t *testing.T) {
	dir, ts, ensureCalled := newTestMCPHarness(t)
	tok, _, err := dir.CreateMCPToken(10, "SysRW", directory.MCPScopeReadWrite, 0)
	if err != nil {
		t.Fatalf("CreateMCPToken sysRW: %v", err)
	}
	sess := connectMCPClient(t, ts.URL+"/admin/mcp", tok)
	opRes, err := sess.CallTool(context.Background(), &mcp.CallToolParams{Name: "ensure_schema"})
	if err != nil || opRes.IsError || !*ensureCalled {
		t.Fatalf("ensure_schema failed: err=%v res=%+v called=%v", err, opRes, *ensureCalled)
	}
	dkimRes, err := sess.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "export_dkim",
		Arguments: map[string]any{"domain": "acme.test"},
	})
	if err != nil || dkimRes.IsError {
		t.Fatalf("export_dkim failed: err=%v res=%+v", err, dkimRes)
	}
}
