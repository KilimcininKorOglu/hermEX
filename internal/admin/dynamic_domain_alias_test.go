package admin

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func doAliasAdminJSON(t *testing.T, ts *httptest.Server, method, path, sess, csrf string, body any) *http.Response {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode request: %v", err)
		}
	}
	req, err := http.NewRequest(method, ts.URL+path, &buf)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if sess != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sess})
	}
	if csrf != "" {
		req.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrf})
		req.Header.Set(csrfHeader, csrf)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	return resp
}

func TestDynamicGroupsAndDomainAliasesREST(t *testing.T) {
	env := newSCIMIntegrationEnv(t)
	sysSess, sysCSRF := adminLoginAs(t, env.ts, "sys@scima.test", "StrongPass123!")
	domSess, domCSRF := adminLoginAs(t, env.ts, "domadmin@scima.test", "StrongPass123!")

	assertDynamicGroupsREST(t, env, sysSess, sysCSRF, domSess, domCSRF)
	assertDomainAliasesREST(t, env, sysSess, sysCSRF, domSess, domCSRF)
}

func assertDynamicGroupsREST(t *testing.T, env *scimIntegrationEnv, sysSess, sysCSRF, domSess, domCSRF string) {
	t.Helper()
	seedRESTEngUser(t, env)
	createBody := map[string]any{
		"listname":  "eng@scima.test",
		"privilege": 2,
		"filter": map[string]any{
			"match_mode": "all",
			"rules":      []map[string]string{{"field": "department", "operator": "equals", "value": "Engineering"}},
		},
	}
	assertRESTStatus(t, env, http.MethodPost, "/admin/mlists/dynamic", sysSess, "", createBody, http.StatusForbidden, "missing CSRF")
	assertRESTStatus(t, env, http.MethodPost, "/admin/mlists/dynamic", domSess, domCSRF, map[string]any{
		"listname": "eng@scimb.test", "privilege": 2, "filter": createBody["filter"],
	}, http.StatusForbidden, "foreign domain create")
	assertRESTStatus(t, env, http.MethodPost, "/admin/mlists/dynamic", domSess, domCSRF, createBody, http.StatusCreated, "create dynamic group")
	assertDynamicGroupPreviewREST(t, env, domSess, domCSRF, createBody["filter"])
}

func seedRESTEngUser(t *testing.T, env *scimIntegrationEnv) {
	t.Helper()
	engUID, err := env.dir.CreateUser("eng1@scima.test", "StrongPass123!", t.TempDir())
	if err != nil || engUID <= 0 {
		t.Fatalf("CreateUser eng1: id=%d err=%v", engUID, err)
	}
	existed, err := env.dir.SetUserProperties("eng1@scima.test", map[uint32]string{0x3A18001F: "Engineering"})
	if err != nil || !existed {
		t.Fatalf("SetUserProperties eng1: existed=%v err=%v", existed, err)
	}
}

func assertRESTStatus(t *testing.T, env *scimIntegrationEnv, method, path, sess, csrf string, body any, want int, label string) {
	t.Helper()
	resp := doAliasAdminJSON(t, env.ts, method, path, sess, csrf, body)
	closeRespBody(t, resp)
	if resp.StatusCode != want {
		t.Fatalf("%s status = %d, want %d", label, resp.StatusCode, want)
	}
}

func assertDynamicGroupPreviewREST(t *testing.T, env *scimIntegrationEnv, domSess, domCSRF string, filter any) {
	t.Helper()
	prevResp := doAliasAdminJSON(t, env.ts, http.MethodPost, "/admin/mlists/dynamic/preview", domSess, domCSRF, map[string]any{
		"domain": "scima.test", "filter": filter,
	})
	defer closeRespBody(t, prevResp)
	if prevResp.StatusCode != http.StatusOK {
		t.Fatalf("preview status = %d, want 200", prevResp.StatusCode)
	}
	var preview struct {
		Members []string `json:"members"`
	}
	if err := json.NewDecoder(prevResp.Body).Decode(&preview); err != nil {
		t.Fatalf("decode preview: %v", err)
	}
	if len(preview.Members) != 1 || preview.Members[0] != "eng1@scima.test" {
		t.Fatalf("preview members = %v, want [eng1@scima.test]", preview.Members)
	}
}

func assertDomainAliasesREST(t *testing.T, env *scimIntegrationEnv, sysSess, sysCSRF, domSess, domCSRF string) {
	t.Helper()
	assertRESTStatus(t, env, http.MethodPost, "/admin/domain-aliases", domSess, domCSRF, map[string]any{
		"alias_domain": "alias.scima.test", "target_domain_id": env.domA, "allow_send_as": true,
	}, http.StatusForbidden, "domain admin create domain alias")
	created := createDomainAliasREST(t, env, sysSess, sysCSRF)
	assertDomainAliasDNSREST(t, env, created.ID, domSess)
	genResp := doAliasAdminJSON(t, env.ts, http.MethodPost, fmt.Sprintf("/admin/domain-aliases/%d/dkim/generate", created.ID), domSess, domCSRF, map[string]any{"selector": "hermex"})
	closeRespBody(t, genResp)
	if genResp.StatusCode != http.StatusOK && genResp.StatusCode != http.StatusCreated {
		t.Fatalf("alias DKIM generate status = %d, want 200/201", genResp.StatusCode)
	}
	assertRESTStatus(t, env, http.MethodDelete, fmt.Sprintf("/admin/domain-aliases/%d", created.ID), sysSess, sysCSRF, nil, http.StatusNoContent, "delete domain alias")
}

func createDomainAliasREST(t *testing.T, env *scimIntegrationEnv, sysSess, sysCSRF string) directory.DomainAlias {
	t.Helper()
	createResp := doAliasAdminJSON(t, env.ts, http.MethodPost, "/admin/domain-aliases", sysSess, sysCSRF, map[string]any{
		"alias_domain": "alias.scima.test", "target_domain_id": env.domA,
		"allow_send_as": true, "mta_sts_enabled": true, "wkd_enabled": true, "dane_enabled": true,
	})
	defer closeRespBody(t, createResp)
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("create domain alias status = %d, want 201", createResp.StatusCode)
	}
	var created directory.DomainAlias
	if err := json.NewDecoder(createResp.Body).Decode(&created); err != nil {
		t.Fatalf("decode created domain alias: %v", err)
	}
	return created
}

func assertDomainAliasDNSREST(t *testing.T, env *scimIntegrationEnv, aliasID int64, domSess string) {
	t.Helper()
	dnsResp := doAliasAdminJSON(t, env.ts, http.MethodGet, fmt.Sprintf("/admin/domain-aliases/%d/dns", aliasID), domSess, "", nil)
	defer closeRespBody(t, dnsResp)
	if dnsResp.StatusCode != http.StatusOK {
		t.Fatalf("domain alias DNS status = %d, want 200", dnsResp.StatusCode)
	}
	var recs []PrescribedRecord
	if err := json.NewDecoder(dnsResp.Body).Decode(&recs); err != nil {
		t.Fatalf("decode alias DNS records: %v", err)
	}
	for i := range recs {
		if recs[i].Type == "MX" && strings.Contains(recs[i].Name, "alias.scima.test") {
			return
		}
	}
	t.Fatalf("alias DNS missing MX record for alias.scima.test: %+v", recs)
}
