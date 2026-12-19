package admin

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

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
