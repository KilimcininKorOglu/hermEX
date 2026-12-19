package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
)

func TestPhishingSimRESTRBACAndLifecycle(t *testing.T) {
	env := newSCIMIntegrationEnv(t)
	sysSess, sysCSRF := adminLoginAs(t, env.ts, "sys@scima.test", "StrongPass123!")
	domSess, domCSRF := adminLoginAs(t, env.ts, "domadmin@scima.test", "StrongPass123!")
	if _, err := env.dir.CreateUser("alice@scima.test", "StrongPass123!", t.TempDir()); err != nil {
		t.Fatal(err)
	}
	var delivered []string
	env.srv.SetPhishingSimDeliverer(func(_ context.Context, rcpt string, _ []byte) error {
		delivered = append(delivered, rcpt)
		return nil
	})
	assertPhishSimRBAC(t, env, sysSess, sysCSRF, domSess, domCSRF)
	assertPhishSimLaunchAndMetrics(t, env, domSess, domCSRF, &delivered)
}

func assertPhishSimRBAC(t *testing.T, env *scimIntegrationEnv, sysSess, sysCSRF, domSess, domCSRF string) {
	t.Helper()
	// Domain admin cannot delete builtin template or create global template or foreign campaign.
	assertRESTStatus(t, env, http.MethodDelete, "/admin/phishing-sim/templates/1", sysSess, sysCSRF, nil, http.StatusConflict, "builtin delete refused")
	assertRESTStatus(t, env, http.MethodPost, "/admin/phishing-sim/templates", domSess, domCSRF, map[string]any{
		"name": "GlobalBad", "mode": "link_click", "lang": "en", "sender_email": "s@sim.example",
		"subject": "S", "html_body": "x", "training_title": "T", "training_body": "B", "scope_type": "global",
	}, http.StatusForbidden, "domain admin global template refused")
	assertRESTStatus(t, env, http.MethodPost, "/admin/phishing-sim/campaigns", domSess, domCSRF, map[string]any{
		"name": "Foreign", "template_id": 1, "scope_type": "domain", "scope_id": env.domB, "target_type": "domain", "lang": "en",
	}, http.StatusForbidden, "domain admin foreign campaign refused")
	assertRESTStatus(t, env, http.MethodPost, "/admin/phishing-sim/campaigns", sysSess, "", map[string]any{
		"name": "NoCSRF", "template_id": 1, "scope_type": "domain", "scope_id": env.domA, "target_type": "domain", "lang": "en",
	}, http.StatusForbidden, "missing CSRF refused")
}

func assertPhishSimLaunchAndMetrics(t *testing.T, env *scimIntegrationEnv, domSess, domCSRF string, delivered *[]string) {
	t.Helper()
	resp := doAliasAdminJSON(t, env.ts, http.MethodPost, "/admin/phishing-sim/campaigns", domSess, domCSRF, map[string]any{
		"name": "Own Sim", "template_id": 3, "scope_type": "domain", "scope_id": env.domA,
		"target_type": "users", "target_users": []string{"alice@scima.test"}, "lang": "en",
	})
	defer closeRespBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create campaign status=%d want 201", resp.StatusCode)
	}
	var camp directory.PhishingSimCampaign
	if err := json.NewDecoder(resp.Body).Decode(&camp); err != nil {
		t.Fatal(err)
	}
	assertRESTStatus(t, env, http.MethodPost, "/admin/phishing-sim/campaigns/"+itoa64(camp.ID)+"/launch", domSess, domCSRF, map[string]any{}, http.StatusOK, "launch own campaign")
	if len(*delivered) != 1 || (*delivered)[0] != "alice@scima.test" {
		t.Fatalf("unexpected delivered slice: %v", *delivered)
	}
	mResp := doAliasAdminJSON(t, env.ts, http.MethodGet, "/admin/phishing-sim/campaigns/"+itoa64(camp.ID)+"/metrics", domSess, domCSRF, nil)
	defer closeRespBody(t, mResp)
	var m directory.PhishingSimMetrics
	if err := json.NewDecoder(mResp.Body).Decode(&m); err != nil || m.DeliveredCount != 1 {
		t.Fatalf("metrics mismatch: m=%+v err=%v", m, err)
	}
	assertPhishSimUIPage(t, env, domSess)
}

func assertPhishSimUIPage(t *testing.T, env *scimIntegrationEnv, sess string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, env.ts.URL+"/admin/ui/phishing-sim", nil)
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
		t.Fatalf("UI phishing-sim status=%d want 200", resp.StatusCode)
	}
}

func TestPhishingSimMCPReadOnlyToken(t *testing.T) {
	env := newSCIMIntegrationEnv(t)
	tok := createReadOnlyMCPToken(t, env, env.sysID, "PhishSimRO")
	sess := connectMCPClient(t, env.ts.URL+"/admin/mcp", tok)
	res, err := sess.CallTool(context.Background(), &mcp.CallToolParams{Name: "list_phishing_sim_templates", Arguments: map[string]any{}})
	if err != nil || res.IsError || !strings.Contains(mcpFirstContentText(res), "Shared Document") {
		t.Fatalf("list_phishing_sim_templates failed: err=%v isErr=%v", err, res.IsError)
	}
	wRes, wErr := sess.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "create_phishing_sim_campaign",
		Arguments: map[string]any{
			"name": "ROBlocked", "template_id": 1, "scope_type": "domain", "scope_id": env.domA,
		},
	})
	if wErr == nil && wRes != nil && !wRes.IsError {
		t.Fatalf("read-only MCP token must not create campaigns")
	}
}
