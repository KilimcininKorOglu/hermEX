package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
)

func TestExpiringGrantsRESTRBACPolicyAndUI(t *testing.T) {
	env := newSCIMIntegrationEnv(t)
	sysSess, sysCSRF := adminLoginAs(t, env.ts, "sys@scima.test", "StrongPass123!")
	domSess, domCSRF := adminLoginAs(t, env.ts, "domadmin@scima.test", "StrongPass123!")
	_, err := env.dir.CreateUser("usera@scima.test", "StrongPass123!", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	assertExpiringGrantsRBACAndPolicy(t, env, sysSess, sysCSRF, domSess, domCSRF)
	assertExpiringGrantsLifecycleAndUI(t, env, sysSess, sysCSRF)
}

func assertExpiringGrantsRBACAndPolicy(t *testing.T, env *scimIntegrationEnv, sysSess, sysCSRF, domSess, domCSRF string) {
	t.Helper()
	pol := map[string]any{
		"notifications_enabled": true, "pre_expiry_warning_hours": 24,
		"max_forward_days": 7, "max_delegate_days": 7,
		"require_expiry_external_forward": true,
		"allow_user_self_forward":         true, "allow_user_external_forward": false,
	}
	assertRESTStatus(t, env, http.MethodPut, "/admin/expiring-grants/settings", sysSess, "", pol, http.StatusForbidden, "missing CSRF")
	assertRESTStatus(t, env, http.MethodPut, "/admin/expiring-grants/settings", domSess, domCSRF, pol, http.StatusForbidden, "domain admin cannot update global settings")
	assertRESTStatus(t, env, http.MethodPut, "/admin/expiring-grants/settings", sysSess, sysCSRF, pol, http.StatusOK, "sysadmin saves settings")
	assertRESTStatus(t, env, http.MethodPut, "/admin/users/usera@scima.test/forward", sysSess, sysCSRF, map[string]any{
		"forwardType": 0, "destination": "ext@outside.org",
	}, http.StatusBadRequest, "external forward without expiry rejected")
	assertRESTStatus(t, env, http.MethodPost, "/admin/expiring-grants", sysSess, sysCSRF, map[string]any{
		"owner_username": "usera@scima.test", "grant_type": "forward", "target": "userb@scima.test",
		"expires_at": time.Now().UTC().Unix() + 30*86400,
	}, http.StatusBadRequest, "forward exceeding max_forward_days rejected")
}

func assertExpiringGrantsLifecycleAndUI(t *testing.T, env *scimIntegrationEnv, sysSess, sysCSRF string) {
	t.Helper()
	exp := time.Now().UTC().Unix() + 3600
	resp := doAliasAdminJSON(t, env.ts, http.MethodPost, "/admin/expiring-grants", sysSess, sysCSRF, map[string]any{
		"owner_username": "usera@scima.test", "grant_type": "forward", "target": "userb@scima.test",
		"forward_type": 0, "expires_at": exp, "reason": "vacation",
	})
	defer closeRespBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create expiring grant status=%d want 201", resp.StatusCode)
	}
	var g directory.ExpiringGrant
	if err := json.NewDecoder(resp.Body).Decode(&g); err != nil || g.ID <= 0 {
		t.Fatalf("decode grant: %+v err=%v", g, err)
	}
	assertRESTStatus(t, env, http.MethodPost, "/admin/expiring-grants/"+itoa64(g.ID)+"/extend", sysSess, sysCSRF, map[string]any{
		"expires_at": exp + 3600,
	}, http.StatusOK, "extend grant")
	assertRESTStatus(t, env, http.MethodPost, "/admin/expiring-grants/"+itoa64(g.ID)+"/revoke", sysSess, sysCSRF, map[string]any{}, http.StatusNoContent, "revoke grant")
	assertRESTStatus(t, env, http.MethodPost, "/admin/expiring-grants/sweep", sysSess, sysCSRF, map[string]any{}, http.StatusOK, "manual sweep")
	assertExpiringGrantsUIPage(t, env, sysSess)
}

func assertExpiringGrantsUIPage(t *testing.T, env *scimIntegrationEnv, sess string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, env.ts.URL+"/admin/ui/expiring-grants", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sess})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer closeRespBody(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("UI /admin/ui/expiring-grants status=%d want 200", resp.StatusCode)
	}
}

func TestExpiringGrantsMCPReadOnlyToken(t *testing.T) {
	env := newSCIMIntegrationEnv(t)
	tok := createReadOnlyMCPToken(t, env, env.sysID, "ExpGrantRO")
	sess := connectMCPClient(t, env.ts.URL+"/admin/mcp", tok)
	res, err := sess.CallTool(context.Background(), &mcp.CallToolParams{Name: "list_expiring_grants", Arguments: map[string]any{}})
	if err != nil || res.IsError || !strings.Contains(mcpFirstContentText(res), "[") {
		t.Fatalf("list_expiring_grants failed: err=%v isErr=%v", err, res.IsError)
	}
	wRes, wErr := sess.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "create_expiring_grant",
		Arguments: map[string]any{
			"owner_username": "alice@scima.test", "grant_type": "forward",
			"target": "bob@scima.test", "expires_at": time.Now().UTC().Unix() + 3600,
		},
	})
	if wErr == nil && wRes != nil && !wRes.IsError {
		t.Fatalf("read-only MCP token must not create expiring grants")
	}
}
