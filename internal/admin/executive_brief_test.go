package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
	"hermex/internal/execbrief"
)

func TestExecutiveBriefRESTUIAndRBAC(t *testing.T) {
	env := newSCIMIntegrationEnv(t)
	sysSess, sysCSRF := adminLoginAs(t, env.ts, "sys@scima.test", "StrongPass123!")
	domSess, domCSRF := adminLoginAs(t, env.ts, "domadmin@scima.test", "StrongPass123!")
	if _, err := env.dir.CreateUser("alice@scima.test", "StrongPass123!", t.TempDir()); err != nil {
		t.Fatal(err)
	}
	assertExecBriefRBAC(t, env, sysSess, sysCSRF, domSess, domCSRF)
	assertExecBriefSendAndArtifacts(t, env, sysSess, sysCSRF)
	assertExecBriefUIPage(t, env, sysSess)
}

func assertExecBriefRBAC(t *testing.T, env *scimIntegrationEnv, sysSess, sysCSRF, domSess, domCSRF string) {
	t.Helper()
	globalBody := map[string]any{
		"name": "Global Brief", "scope_type": "global", "scope_id": 0,
		"enabled": true, "day_of_week": 1, "hour_utc": 8, "lang": "en",
		"auto_include_admins": true, "include_pdf": true, "lookback_days": 7,
	}
	assertRESTStatus(t, env, http.MethodPost, "/admin/executive-brief/policies", sysSess, "", globalBody, http.StatusForbidden, "missing CSRF")
	assertRESTStatus(t, env, http.MethodPost, "/admin/executive-brief/policies", domSess, domCSRF, globalBody, http.StatusForbidden, "domain admin cannot create global")
	assertRESTStatus(t, env, http.MethodPost, "/admin/executive-brief/policies", domSess, domCSRF, map[string]any{
		"name": "Foreign", "scope_type": "domain", "scope_id": env.domB, "auto_include_admins": true, "lang": "en", "day_of_week": 1, "hour_utc": 8, "lookback_days": 7,
	}, http.StatusForbidden, "domain admin cannot create foreign domain")
	assertRESTStatus(t, env, http.MethodPost, "/admin/executive-brief/policies", domSess, domCSRF, map[string]any{
		"name": "Own", "scope_type": "domain", "scope_id": env.domA, "auto_include_admins": true, "lang": "tr", "day_of_week": 1, "hour_utc": 8, "lookback_days": 7,
	}, http.StatusCreated, "domain admin own domain")
	assertRESTStatus(t, env, http.MethodPost, "/admin/executive-brief/preview", domSess, domCSRF, map[string]any{
		"scope_type": "domain", "scope_id": env.domB, "lookback_days": 7,
	}, http.StatusForbidden, "domain admin cannot preview foreign domain")
}

func assertExecBriefSendAndArtifacts(t *testing.T, env *scimIntegrationEnv, sysSess, sysCSRF string) {
	t.Helper()
	var delivered []string
	resp := doAliasAdminJSON(t, env.ts, http.MethodPost, "/admin/executive-brief/policies", sysSess, sysCSRF, map[string]any{
		"name": "Sys Weekly", "scope_type": "domain", "scope_id": env.domA, "enabled": true,
		"day_of_week": 1, "hour_utc": 8, "lang": "tr", "auto_include_admins": true,
		"extra_recipients": []string{"exec@scima.test"}, "include_pdf": true, "live_dns_checks": false, "lookback_days": 7,
	})
	defer closeRespBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create policy status=%d want 201", resp.StatusCode)
	}
	var pol directory.ExecutiveBriefPolicy
	if err := json.NewDecoder(resp.Body).Decode(&pol); err != nil {
		t.Fatal(err)
	}
	srvResp := doAliasAdminJSON(t, env.ts, http.MethodPost, "/admin/executive-brief/policies/"+itoa64(pol.ID)+"/send", sysSess, sysCSRF, map[string]any{})
	defer closeRespBody(t, srvResp)
	if srvResp.StatusCode != http.StatusOK {
		t.Fatalf("send policy status=%d want 200 (delivered=%v)", srvResp.StatusCode, delivered)
	}
	var payload struct {
		Run    directory.ExecutiveBriefRun `json:"run"`
		Report execbrief.Report            `json:"report"`
	}
	if err := json.NewDecoder(srvResp.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if payload.Run.ID <= 0 || !payload.Run.IncludePDF {
		t.Fatalf("unexpected run payload: %+v", payload.Run)
	}
	assertRunHTMLAndPDFEndpoints(t, env, sysSess, payload.Run.ID)
}

func assertRunHTMLAndPDFEndpoints(t *testing.T, env *scimIntegrationEnv, sysSess string, runID int64) {
	t.Helper()
	htmlResp := doAliasAdminJSON(t, env.ts, http.MethodGet, "/admin/executive-brief/runs/"+itoa64(runID)+"/html", sysSess, "", nil)
	defer closeRespBody(t, htmlResp)
	hBody, hErr := io.ReadAll(htmlResp.Body)
	if hErr != nil || htmlResp.StatusCode != http.StatusOK || !bytes.Contains(hBody, []byte("Sys Weekly")) {
		t.Fatalf("run html failed: status=%d err=%v", htmlResp.StatusCode, hErr)
	}
	pdfResp := doAliasAdminJSON(t, env.ts, http.MethodGet, "/admin/executive-brief/runs/"+itoa64(runID)+"/pdf", sysSess, "", nil)
	defer closeRespBody(t, pdfResp)
	pBody, pErr := io.ReadAll(pdfResp.Body)
	if pErr != nil || pdfResp.StatusCode != http.StatusOK || !bytes.HasPrefix(pBody, []byte("%PDF-1.4")) {
		t.Fatalf("run pdf failed: status=%d err=%v", pdfResp.StatusCode, pErr)
	}
}

func assertExecBriefUIPage(t *testing.T, env *scimIntegrationEnv, sysSess string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, env.ts.URL+"/admin/ui/executive-brief", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sysSess})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer closeRespBody(t, resp)
	body, rErr := io.ReadAll(resp.Body)
	if rErr != nil || resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "/admin/ui/executive-brief/policies") {
		t.Fatalf("UI page failed: status=%d err=%v", resp.StatusCode, rErr)
	}
}

func TestExecutiveBriefMCPReadOnlyToken(t *testing.T) {
	env := newSCIMIntegrationEnv(t)
	sysTok := createReadOnlyMCPToken(t, env, env.sysID, "ExecBriefSysRO")
	domTok := createReadOnlyMCPToken(t, env, env.domUID, "ExecBriefDomRO")
	sysSess := connectMCPClient(t, env.ts.URL+"/admin/mcp", sysTok)
	res, err := sysSess.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "preview_executive_brief",
		Arguments: map[string]any{"scope_type": "domain", "scope_id": env.domA, "lookback_days": 7},
	})
	if err != nil || res.IsError {
		t.Fatalf("preview_executive_brief failed for RO token: err=%v text=%s", err, mcpFirstContentText(res))
	}
	domSess := connectMCPClient(t, env.ts.URL+"/admin/mcp", domTok)
	bad, bErr := domSess.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "preview_executive_brief",
		Arguments: map[string]any{"scope_type": "domain", "scope_id": env.domB, "lookback_days": 7},
	})
	if bErr != nil || !bad.IsError {
		t.Fatalf("expected cross-domain denial, err=%v isError=%v", bErr, bad.IsError)
	}
}
