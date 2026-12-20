package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func TestRoutingMatrixAPIAndUISecurity(t *testing.T) {
	env := newAdminAntiBECEnv(t)
	sysSess, sysCSRF := adminLoginAs(t, env.ts, "sys@zapa.test", "StrongPass123!")
	domSess, domCSRF := adminLoginAs(t, env.ts, "domadmin@zapa.test", "StrongPass123!")
	domAID, domBID := findTestDomainIDs(t, env.ts, sysSess)

	ruleID := assertRoutingMatrixRBACAndCRUD(t, env.ts, sysSess, sysCSRF, domSess, domCSRF, domAID, domBID)
	assertRoutingMatrixSimAndUI(t, env.ts, sysSess, sysCSRF, domSess, domCSRF, ruleID)
}

func findTestDomainIDs(t *testing.T, ts *httptest.Server, sysSess string) (int64, int64) {
	t.Helper()
	body := wantBody(t, authedGET(t, ts, "/admin/domains", sysSess), http.StatusOK, "list domains")
	var doms []directory.DomainInfo
	if err := json.Unmarshal([]byte(body), &doms); err != nil {
		t.Fatal(err)
	}
	var aID, bID int64
	for i := range doms {
		switch doms[i].Name {
		case "zapa.test":
			aID = doms[i].ID
		case "zapb.test":
			bID = doms[i].ID
		}
	}
	if aID == 0 || bID == 0 {
		t.Fatalf("missing seeded domains: %+v", doms)
	}
	return aID, bID
}

func assertRoutingMatrixRBACAndCRUD(t *testing.T, ts *httptest.Server, sysSess, sysCSRF, domSess, domCSRF string, domAID, domBID int64) int64 {
	t.Helper()
	// Cross-tenant create must be rejected.
	wantStatus(t, spamTrapJSONReq(t, ts, http.MethodPost, "/admin/routing-matrix", domSess, domCSRF, map[string]any{
		"domain_id": domBID, "name": "cross-dom", "domain_match_mode": "wildcard_single", "target_type": "drop",
	}), http.StatusForbidden, "cross-domain create routing rule")
	// Invalid regex must be rejected.
	wantStatus(t, spamTrapJSONReq(t, ts, http.MethodPost, "/admin/routing-matrix", domSess, domCSRF, map[string]any{
		"domain_id": domAID, "name": "bad-re", "domain_match_mode": "regex", "domain_pattern": "[unclosed", "target_type": "drop",
	}), http.StatusBadRequest, "invalid regex rejected")
	resp := spamTrapJSONReq(t, ts, http.MethodPost, "/admin/routing-matrix", domSess, domCSRF, map[string]any{
		"domain_id": domAID, "name": "wc-rule", "priority": 20, "enabled": true,
		"domain_match_mode": "wildcard_single", "domain_pattern": "*.zapa.test",
		"local_match_mode": "glob", "local_pattern": "alert*",
		"target_type": "drop", "stop_processing": true,
	})
	body := wantBody(t, resp, http.StatusCreated, "domain admin create rule")
	var created directory.RecipientRoutingRule
	if err := json.Unmarshal([]byte(body), &created); err != nil || created.ID == 0 {
		t.Fatalf("decode created rule: %v %s", err, body)
	}
	wantStatus(t, spamTrapJSONReq(t, ts, http.MethodPut, "/admin/routing-matrix/"+int64Str(created.ID), sysSess, sysCSRF, map[string]any{"priority": 10}), http.StatusOK, "update rule")
	return created.ID
}

func assertRoutingMatrixSimAndUI(t *testing.T, ts *httptest.Server, sysSess, sysCSRF, domSess, domCSRF string, ruleID int64) {
	t.Helper()
	simBody := wantBody(t, spamTrapJSONReq(t, ts, http.MethodPost, "/admin/routing-matrix/simulate", domSess, domCSRF, map[string]any{
		"recipient": "alerts@eu.zapa.test", "sender": "x@ext.test",
	}), http.StatusOK, "simulate rule")
	if !strings.Contains(simBody, `"matched":true`) {
		t.Fatalf("expected simulation match, got %s", simBody)
	}
	wantStatus(t, authedGET(t, ts, "/admin/routing-matrix/hits", domSess), http.StatusOK, "list hits")
	wantStatus(t, authedGET(t, ts, "/admin/routing-matrix/stats", domSess), http.StatusOK, "stats")
	page := wantBody(t, authedGET(t, ts, "/admin/ui/routing-matrix", sysSess), http.StatusOK, "ui page")
	if !strings.Contains(page, "wc-rule") {
		t.Fatal("ui page missing created rule")
	}
	wantStatus(t, htmxPOST(t, ts, "/admin/ui/routing-matrix/"+int64Str(ruleID)+"/delete", sysSess, "", url.Values{}), http.StatusForbidden, "missing csrf rejected")
	wantStatus(t, htmxPOST(t, ts, "/admin/ui/routing-matrix/"+int64Str(ruleID)+"/delete", sysSess, sysCSRF, url.Values{"_csrf": {sysCSRF}}), http.StatusOK, "ui delete rule")
}
