package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
	"hermex/internal/mailflow"
)

func TestMailFlowSimulatorRBACAndREST(t *testing.T) {
	env := newSCIMIntegrationEnv(t)
	sysSess, sysCSRF := adminLoginAs(t, env.ts, "sys@scima.test", "StrongPass123!")
	domSess, domCSRF := adminLoginAs(t, env.ts, "domadmin@scima.test", "StrongPass123!")
	if _, err := env.dir.CreateUser("alice@scima.test", "StrongPass123!", t.TempDir()); err != nil {
		t.Fatal(err)
	}
	assertMailFlowRESTStatuses(t, env, sysSess, sysCSRF, domSess, domCSRF)
	assertMailFlowUIForm(t, env, sysSess, sysCSRF)
}

func assertMailFlowRESTStatuses(t *testing.T, env *scimIntegrationEnv, sysSess, sysCSRF, domSess, domCSRF string) {
	t.Helper()
	okBody := map[string]any{"from": "ext@outside.example", "recipients": []string{"alice@scima.test"}, "subject": "Hello"}
	assertRESTStatus(t, env, http.MethodPost, "/admin/mailflow/simulate", sysSess, "", okBody, http.StatusForbidden, "missing CSRF")
	assertRESTStatus(t, env, http.MethodPost, "/admin/mailflow/simulate", domSess, domCSRF, map[string]any{
		"from": "ext@outside.example", "recipients": []string{"bob@scimb.test"}, "subject": "Cross Domain",
	}, http.StatusForbidden, "foreign domain simulation")
	assertRESTStatus(t, env, http.MethodPost, "/admin/mailflow/simulate", domSess, domCSRF, okBody, http.StatusOK, "domain admin own domain")

	resp := doAliasAdminJSON(t, env.ts, http.MethodPost, "/admin/mailflow/simulate", sysSess, sysCSRF, okBody)
	defer closeRespBody(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("sys simulate status = %d, want 200", resp.StatusCode)
	}
	var out mailflow.SimulateResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode simulation: %v", err)
	}
	if !out.DryRun || len(out.Steps) < 6 {
		t.Fatalf("unexpected simulation response: dry_run=%v steps=%d", out.DryRun, len(out.Steps))
	}
}

func assertMailFlowUIForm(t *testing.T, env *scimIntegrationEnv, sysSess, sysCSRF string) {
	t.Helper()
	form := url.Values{
		"_csrf":      {sysCSRF},
		"from":       {"ext@outside.example"},
		"recipients": {"alice@scima.test"},
		"subject":    {"UI Test"},
		"body":       {"Hello from UI"},
	}
	req, err := http.NewRequest(http.MethodPost, env.ts.URL+"/admin/ui/mailflow-simulator/run", bytes.NewBufferString(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sysSess})
	req.AddCookie(&http.Cookie{Name: csrfCookie, Value: sysCSRF})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer closeRespBody(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("UI run status = %d, want 200", resp.StatusCode)
	}
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(bodyBytes), "envelope") {
		t.Fatalf("UI simulation output missing envelope stage")
	}
}

func TestMailFlowSimulatorMCPReadOnlyToken(t *testing.T) {
	env := newSCIMIntegrationEnv(t)
	aliceID, err := env.dir.CreateUser("alice@scima.test", "StrongPass123!", t.TempDir())
	if err != nil || aliceID <= 0 {
		t.Fatalf("CreateUser alice: id=%d err=%v", aliceID, err)
	}
	sysTok := createReadOnlyMCPToken(t, env, env.sysID, "MailFlowSysRead")
	domTok := createReadOnlyMCPToken(t, env, env.domUID, "MailFlowDomRead")

	sysSess := connectMCPClient(t, env.ts.URL+"/admin/mcp", sysTok)
	assertMCPSimulateOK(t, sysSess, "alice@scima.test")

	domSess := connectMCPClient(t, env.ts.URL+"/admin/mcp", domTok)
	assertMCPSimulateOK(t, domSess, "alice@scima.test")
	assertMCPSimulateError(t, domSess, map[string]any{
		"from": "ext@outside.example", "recipients": []string{"bob@scimb.test"}, "subject": "Cross",
	}, "domain outside caller scope")
	assertMCPSimulateError(t, sysSess, map[string]any{
		"from": "ext@outside.example", "recipients": []string{}, "subject": "Missing",
	}, "recipient")
}

func createReadOnlyMCPToken(t *testing.T, env *scimIntegrationEnv, userID int64, name string) string {
	t.Helper()
	tok, info, err := env.dir.CreateMCPToken(userID, name, directory.MCPScopeRead, 0)
	if err != nil || info.ID <= 0 || tok == "" {
		t.Fatalf("CreateMCPToken %s: id=%d err=%v", name, info.ID, err)
	}
	return tok
}

func assertMCPSimulateOK(t *testing.T, sess *mcp.ClientSession, recipient string) {
	t.Helper()
	res, err := sess.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "simulate_mail_flow",
		Arguments: map[string]any{
			"from":       "ext@outside.example",
			"recipients": []string{recipient},
			"subject":    "MCP ReadOnly",
		},
	})
	if err != nil {
		t.Fatalf("CallTool simulate_mail_flow err: %v", err)
	}
	txt := mcpFirstContentText(res)
	if res.IsError {
		t.Fatalf("simulate_mail_flow returned error for read-only token: %s", txt)
	}
	var out mailflow.SimulateResponse
	if uErr := json.Unmarshal([]byte(txt), &out); uErr != nil {
		t.Fatalf("unmarshal simulate_mail_flow output %q: %v", txt, uErr)
	}
	if !out.DryRun || len(out.Steps) < 6 {
		t.Fatalf("unexpected MCP simulation response: dry_run=%v steps=%d", out.DryRun, len(out.Steps))
	}
}

func assertMCPSimulateError(t *testing.T, sess *mcp.ClientSession, args map[string]any, wantSubstr string) {
	t.Helper()
	res, err := sess.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "simulate_mail_flow",
		Arguments: args,
	})
	if err != nil {
		t.Fatalf("CallTool simulate_mail_flow err: %v", err)
	}
	txt := mcpFirstContentText(res)
	if !res.IsError || !strings.Contains(strings.ToLower(txt), strings.ToLower(wantSubstr)) {
		t.Fatalf("expected IsError containing %q, got isError=%v text=%q", wantSubstr, res.IsError, txt)
	}
}

func mcpFirstContentText(res *mcp.CallToolResult) string {
	if res == nil || len(res.Content) == 0 {
		return ""
	}
	if tc, ok := res.Content[0].(*mcp.TextContent); ok {
		return tc.Text
	}
	return ""
}
