package admin

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
)

func TestAdminDLPRulesAPIAndScoping(t *testing.T) {
	dom1 := directory.DomainInfo{ID: 1, Name: "acme.test", OrgID: 10}
	dom2 := directory.DomainInfo{ID: 2, Name: "other.test", OrgID: 20}
	srv, dir, unusedMod, tok := setupAdminRuleTestServer(t, []directory.Permission{
		{Name: directory.PermDomainAdmin, Params: "1"},
	}, dom1, dom2)
	if unusedMod == nil || dir == nil {
		t.Fatal("unexpected nil setup")
	}

	assertAdminDLPRBACAndCreate(t, srv, tok)
	assertAdminDLPDryRunAndLifecycle(t, srv, dir, tok)
}

func assertAdminDLPRBACAndCreate(t *testing.T, srv *Server, tok string) {
	t.Helper()
	recForbidden := adminAPICall(srv, tok, http.MethodPost, "/admin/dlp-rules", map[string]any{
		"name": "Forbidden Global", "scope_type": "global", "direction": "outbound", "action": "block",
		"detectors": map[string]any{"builtin": []string{"credit_card"}},
	})
	if recForbidden.Code != http.StatusForbidden {
		t.Fatalf("create global rule status = %d, want 403 (%s)", recForbidden.Code, recForbidden.Body.String())
	}

	recCreate := adminAPICall(srv, tok, http.MethodPost, "/admin/dlp-rules", map[string]any{
		"name": "Domain IBAN Guard", "scope_type": "domain", "scope_id": 1, "priority": 10,
		"enabled": true, "direction": "outbound", "action": "warn",
		"policy_tip": "Check IBAN", "allow_override": true,
		"detectors": map[string]any{"builtin": []string{"iban"}, "scan_attachments": true},
	})
	if recCreate.Code != http.StatusCreated {
		t.Fatalf("create dom1 dlp rule status = %d, want 201 (%s)", recCreate.Code, recCreate.Body.String())
	}
	var created directory.DLPRule
	mustNoErr(t, json.Unmarshal(recCreate.Body.Bytes(), &created), "unmarshal created dlp rule")
}

func assertAdminDLPDryRunAndLifecycle(t *testing.T, srv *Server, dir *fakeDir, tok string) {
	t.Helper()
	recTest := adminAPICall(srv, tok, http.MethodPost, "/admin/dlp-rules/test", map[string]any{
		"sender": "alice@acme.test", "recipients": []string{"ext@partner.test"},
		"subject": "Bank", "body": "IBAN TR330006100519786457841326",
	})
	body := recTest.Body.String()
	if recTest.Code != http.StatusOK || !strings.Contains(body, `"decision":"warn"`) || !strings.Contains(body, "TR33 **** **** 1326") {
		t.Fatalf("unexpected dry-run result (%d): %s", recTest.Code, body)
	}
	if len(dir.dlpIncidents) != 0 {
		t.Fatalf("dry run must not record incidents")
	}

	recUpd := adminAPICall(srv, tok, http.MethodPut, "/admin/dlp-rules/1", map[string]any{
		"name": "Domain IBAN Block", "scope_type": "domain", "scope_id": 1, "priority": 10,
		"enabled": true, "direction": "outbound", "action": "block",
		"detectors": map[string]any{"builtin": []string{"iban"}},
	})
	if recUpd.Code != http.StatusOK {
		t.Fatalf("update dlp rule status = %d (%s)", recUpd.Code, recUpd.Body.String())
	}
	recDel := adminAPICall(srv, tok, http.MethodDelete, "/admin/dlp-rules/1", nil)
	if recDel.Code != http.StatusNoContent {
		t.Fatalf("delete dlp rule status = %d", recDel.Code)
	}
}

func TestAdminDLPIncidentsAndUI(t *testing.T) {
	dom1 := directory.DomainInfo{ID: 1, Name: "acme.test", OrgID: 10}
	dom2 := directory.DomainInfo{ID: 2, Name: "other.test", OrgID: 20}
	srv, dir, unusedMod, tok := setupAdminRuleTestServer(t, []directory.Permission{
		{Name: directory.PermSystemAdmin},
	}, dom1, dom2)
	if unusedMod == nil || dir == nil {
		t.Fatal("unexpected nil setup")
	}
	seedAdminDLPIncident(t, dir)
	assertAdminDLPUIRenderAndCreate(t, srv, tok)
	assertAdminDLPToggleAndPurge(t, srv, dir, tok)
}

func seedAdminDLPIncident(t *testing.T, dir *fakeDir) {
	t.Helper()
	incID, err := dir.RecordDLPIncident(directory.DLPIncident{
		RuleID: 1, RuleName: "PCI Shield", ScopeType: directory.RuleScopeGlobal, DomainID: 1, OrgID: 10,
		Direction: directory.RuleDirOutbound, Action: directory.DLPActionBlock,
		Sender: "alice@acme.test", Recipients: []string{"ext@far.test"}, Subject: "Card",
		Matches:      []directory.DLPIncidentMatch{{Type: directory.DLPDetectorCreditCard, Source: "body", MaskedPreview: "4111 **** **** 1111", Count: 1}},
		TotalMatches: 1, CreatedAt: time.Now().Add(-72 * time.Hour).Unix(),
	})
	mustNoErr(t, err, "record dlp incident")
	if incID <= 0 {
		t.Fatalf("expected positive incident id, got %d", incID)
	}
}

func assertAdminDLPUIRenderAndCreate(t *testing.T, srv *Server, tok string) {
	t.Helper()
	uiPage := adminUIGet(srv, tok, "/admin/ui/dlp")
	html := uiPage.Body.String()
	if uiPage.Code != http.StatusOK || !strings.Contains(html, "PCI Shield") || !strings.Contains(html, "4111 **** **** 1111") {
		t.Fatalf("unexpected dlp HTML page (%d):\n%s", uiPage.Code, html)
	}
	form := url.Values{
		"name": {"UI TCKN"}, "scope": {"global:0"}, "priority": {"25"},
		"direction": {"outbound"}, "builtin": {"tr_tckn"}, "min_matches": {"1"}, "action": {"block"},
	}
	uiCreate := adminUIPostForm(srv, tok, "csrf-tok", "/admin/ui/dlp/rules", form)
	if uiCreate.Code != http.StatusOK || !strings.Contains(uiCreate.Body.String(), "UI TCKN") {
		t.Fatalf("UI create status=%d body=%s", uiCreate.Code, uiCreate.Body.String())
	}
}

func assertAdminDLPToggleAndPurge(t *testing.T, srv *Server, dir *fakeDir, tok string) {
	t.Helper()
	uiToggle := adminUIPostForm(srv, tok, "csrf-tok", "/admin/ui/dlp/rules/1/toggle", nil)
	if uiToggle.Code != http.StatusOK || len(dir.dlpRules) != 1 || dir.dlpRules[0].Enabled {
		t.Fatalf("UI toggle failed: status=%d rules=%+v", uiToggle.Code, dir.dlpRules)
	}
	purgeRec := adminAPICall(srv, tok, http.MethodDelete, "/admin/dlp-incidents?days=1", nil)
	if purgeRec.Code != http.StatusOK || !strings.Contains(purgeRec.Body.String(), `"deleted":1`) {
		t.Fatalf("purge status=%d body=%s", purgeRec.Code, purgeRec.Body.String())
	}
}
