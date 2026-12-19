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

func TestWORMRESTUIAndRBAC(t *testing.T) {
	env := newSCIMIntegrationEnv(t)
	sysSess, sysCSRF := adminLoginAs(t, env.ts, "sys@scima.test", "StrongPass123!")
	domSess, domCSRF := adminLoginAs(t, env.ts, "domadmin@scima.test", "StrongPass123!")
	vaultDir := t.TempDir()
	assertWORMRBAC(t, env, sysSess, sysCSRF, domSess, domCSRF, vaultDir)
	assertWORMSealVerifyAndUI(t, env, sysSess, sysCSRF, vaultDir)
}

func assertWORMRBAC(t *testing.T, env *scimIntegrationEnv, sysSess, sysCSRF, domSess, domCSRF, vaultDir string) {
	t.Helper()
	body := map[string]any{
		"name": "RBAC Local", "kind": "local_worm", "local_path": vaultDir,
		"lock_mode": "COMPLIANCE", "default_retention_days": 30, "tsa_mode": "self_signed", "enabled": true,
	}
	assertRESTStatus(t, env, http.MethodPost, "/admin/worm/targets", sysSess, "", body, http.StatusForbidden, "missing CSRF")
	assertRESTStatus(t, env, http.MethodPost, "/admin/worm/targets", domSess, domCSRF, body, http.StatusForbidden, "domain admin cannot create target")
}

func assertWORMSealVerifyAndUI(t *testing.T, env *scimIntegrationEnv, sysSess, sysCSRF, vaultDir string) {
	t.Helper()
	resp := doAliasAdminJSON(t, env.ts, http.MethodPost, "/admin/worm/targets", sysSess, sysCSRF, map[string]any{
		"name": "Primary Local Vault", "kind": "local_worm", "local_path": vaultDir,
		"lock_mode": "COMPLIANCE", "default_retention_days": 30, "tsa_mode": "self_signed", "enabled": true,
	})
	defer closeRespBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create worm target status=%d want 201", resp.StatusCode)
	}
	var tgt directory.WORMTarget
	if err := json.NewDecoder(resp.Body).Decode(&tgt); err != nil {
		t.Fatal(err)
	}
	assertRESTStatus(t, env, http.MethodPost, "/admin/worm/targets/"+itoa64(tgt.ID)+"/test", sysSess, sysCSRF, map[string]any{}, http.StatusOK, "test local target")
	sealResp := doAliasAdminJSON(t, env.ts, http.MethodPost, "/admin/worm/seal", sysSess, sysCSRF, map[string]any{
		"target_id": tgt.ID, "source_type": "journaling", "scope_type": "domain", "scope_id": env.domA,
		"sender": "alice@scima.test", "recipients": []string{"bob@scima.test"},
		"raw_eml": "From: alice@scima.test\r\nSubject: WORM\r\n\r\nImmutable\r\n",
	})
	defer closeRespBody(t, sealResp)
	if sealResp.StatusCode != http.StatusCreated {
		t.Fatalf("seal status=%d want 201", sealResp.StatusCode)
	}
	var rec directory.WORMRecord
	if err := json.NewDecoder(sealResp.Body).Decode(&rec); err != nil || rec.ID <= 0 {
		t.Fatalf("decode sealed record: id=%d err=%v", rec.ID, err)
	}
	assertRESTStatus(t, env, http.MethodDelete, "/admin/worm/targets/"+itoa64(tgt.ID), sysSess, sysCSRF, nil, http.StatusConflict, "locked target delete refused")
	assertRESTStatus(t, env, http.MethodPost, "/admin/worm/records/"+itoa64(rec.ID)+"/extend-retention", sysSess, sysCSRF, map[string]any{"retain_until": time.Now().Unix()}, http.StatusBadRequest, "shorten retention refused")
	assertRESTStatus(t, env, http.MethodPost, "/admin/worm/records/"+itoa64(rec.ID)+"/verify", sysSess, sysCSRF, map[string]any{}, http.StatusOK, "verify record")
	assertWORMUIPage(t, env, sysSess)
}

func assertWORMUIPage(t *testing.T, env *scimIntegrationEnv, sess string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, env.ts.URL+"/admin/ui/worm", nil)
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
		t.Fatalf("UI /admin/ui/worm status=%d want 200", resp.StatusCode)
	}
}

func TestWORMMCPReadOnlyToken(t *testing.T) {
	env := newSCIMIntegrationEnv(t)
	tok := createReadOnlyMCPToken(t, env, env.sysID, "WORMRO")
	sess := connectMCPClient(t, env.ts.URL+"/admin/mcp", tok)
	res, err := sess.CallTool(context.Background(), &mcp.CallToolParams{Name: "list_worm_targets", Arguments: map[string]any{}})
	if err != nil || res.IsError || !strings.Contains(mcpFirstContentText(res), "[") {
		t.Fatalf("list_worm_targets failed: err=%v isErr=%v", err, res.IsError)
	}
	wRes, wErr := sess.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "create_worm_target",
		Arguments: map[string]any{"name": "Blocked", "kind": "local_worm", "local_path": t.TempDir()},
	})
	if wErr == nil && wRes != nil && !wRes.IsError {
		t.Fatalf("read-only MCP token must not create worm targets")
	}
}
