package admin

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func newAdminAntiBECEnv(t *testing.T) *adminZAPTestEnv {
	t.Helper()
	env := newAdminZAPEnv(t)
	seedRoleUser(t, env.dir, "compliance@zapa.test", "AB_Compliance", directory.PermComplianceAdmin)
	seedRoleUser(t, env.dir, "sysro@zapa.test", "AB_SysRO", directory.PermSystemAdminRO)
	return env
}

func TestAdminAntiBECRBACMatrix(t *testing.T) {
	env := newAdminAntiBECEnv(t)
	unauth, err := http.Get(env.ts.URL + "/admin/antibec/policies")
	if err != nil {
		t.Fatal(err)
	}
	wantStatus(t, unauth, http.StatusUnauthorized, "unauth antibec policies")

	hdSess, hdCSRF := adminLoginAs(t, env.ts, "helpdesk@zapa.test", "StrongPass123!")
	wantStatus(t, authedGET(t, env.ts, "/admin/antibec/policies", hdSess), http.StatusForbidden, "helpdesk policies")
	wantStatus(t, authedGET(t, env.ts, "/admin/ui/antibec", hdSess), http.StatusForbidden, "helpdesk ui")
	wantStatus(t, authedReq(t, env.ts, http.MethodPut, "/admin/antibec/policy", hdSess, hdCSRF, `{"scope_type":"global","scope_id":0,"vip_action":"tag","lookalike_action":"tag","lookalike_max_distance":1}`), http.StatusForbidden, "helpdesk write")

	roSess, roCSRF := adminLoginAs(t, env.ts, "sysro@zapa.test", "StrongPass123!")
	wantStatus(t, authedGET(t, env.ts, "/admin/antibec/policy?scope_type=global", roSess), http.StatusOK, "sysro read global")
	wantStatus(t, authedReq(t, env.ts, http.MethodPut, "/admin/antibec/policy", roSess, roCSRF, `{"scope_type":"global","scope_id":0,"vip_action":"tag","lookalike_action":"tag","lookalike_max_distance":1}`), http.StatusForbidden, "sysro write global")

	audSess, audCSRF := adminLoginAs(t, env.ts, "auditor@zapa.test", "StrongPass123!")
	wantStatus(t, authedGET(t, env.ts, "/admin/antibec/events", audSess), http.StatusOK, "auditor read events")
	wantStatus(t, authedReq(t, env.ts, http.MethodPost, "/admin/antibec/vips", audSess, audCSRF, `{"scope_type":"global","display_name":"Boss"}`), http.StatusForbidden, "auditor write vip")

	assertAntiBECDomainAndComplianceScope(t, env)
}

func assertAntiBECDomainAndComplianceScope(t *testing.T, env *adminZAPTestEnv) {
	t.Helper()
	domSess, domCSRF := adminLoginAs(t, env.ts, "domadmin@zapa.test", "StrongPass123!")
	wantStatus(t, authedReq(t, env.ts, http.MethodPut, "/admin/antibec/policy", domSess, domCSRF, `{"scope_type":"global","scope_id":0,"external_tag_enabled":true,"bec_enabled":true,"vip_action":"tag","lookalike_action":"tag","lookalike_max_distance":1}`), http.StatusForbidden, "domain admin global write")
	wantStatus(t, authedReq(t, env.ts, http.MethodPut, "/admin/antibec/policy", domSess, domCSRF, fmt.Sprintf(`{"scope_type":"domain","scope_id":%d,"external_tag_enabled":true,"bec_enabled":true,"vip_action":"tag","lookalike_action":"tag","lookalike_max_distance":1}`, env.domB)), http.StatusForbidden, "domain admin cross-domain write")
	wantStatus(t, authedReq(t, env.ts, http.MethodPut, "/admin/antibec/policy", domSess, domCSRF, fmt.Sprintf(`{"scope_type":"domain","scope_id":%d,"external_tag_enabled":true,"bec_enabled":true,"vip_action":"junk","lookalike_action":"quarantine","lookalike_max_distance":1}`, env.domA)), http.StatusOK, "domain admin own domain write")
	wantStatus(t, authedReq(t, env.ts, http.MethodPost, "/admin/antibec/test", domSess, domCSRF, fmt.Sprintf(`{"domain_id":%d,"from_header":"ceo@evil.test"}`, env.domB)), http.StatusForbidden, "domain admin cross-domain sim")

	compSess, compCSRF := adminLoginAs(t, env.ts, "compliance@zapa.test", "StrongPass123!")
	wantStatus(t, authedReq(t, env.ts, http.MethodPut, "/admin/antibec/policy", compSess, compCSRF, `{"scope_type":"global","scope_id":0,"external_tag_enabled":true,"bec_enabled":true,"protect_own_domains":true,"auto_protect_directory":true,"vip_action":"tag","lookalike_action":"quarantine","lookalike_max_distance":1}`), http.StatusOK, "compliance global write")
}

func TestAdminAntiBECVIPsSimulatorAndUI(t *testing.T) {
	env := newAdminAntiBECEnv(t)
	sess, csrf := adminLoginAs(t, env.ts, "sys@zapa.test", "StrongPass123!")

	vipBody := wantBody(t, authedReq(t, env.ts, http.MethodPost, "/admin/antibec/vips", sess, csrf, fmt.Sprintf(`{"scope_type":"domain","scope_id":%d,"display_name":"Kerem CEO","email":"kerem@zapa.test","aliases":["Chief Exec"]}`, env.domA)), http.StatusCreated, "create vip")
	var vip directory.AntiBECVIP
	if err := json.Unmarshal([]byte(vipBody), &vip); err != nil || vip.ID <= 0 {
		t.Fatalf("unexpected vip body: %s err=%v", vipBody, err)
	}
	listBody := wantBody(t, authedGET(t, env.ts, "/admin/antibec/vips", sess), http.StatusOK, "list vips")
	if !strings.Contains(listBody, "Kerem CEO") {
		t.Fatalf("vips list missing entry: %s", listBody)
	}
	simBody := wantBody(t, authedReq(t, env.ts, http.MethodPost, "/admin/antibec/test", sess, csrf, fmt.Sprintf(`{"domain_id":%d,"from_header":"\"Kerem CEO\" <scam@evil.example>","envelope_from":"scam@evil.example","subject":"Wire"}`, env.domA)), http.StatusOK, "simulate vip spoof")
	if !strings.Contains(simBody, `"match_type":"vip_impersonation"`) {
		t.Fatalf("expected vip_impersonation in simulator output: %s", simBody)
	}
	lookBody := wantBody(t, authedReq(t, env.ts, http.MethodPost, "/admin/antibec/test", sess, csrf, fmt.Sprintf(`{"domain_id":%d,"from_header":"pay@zapa-billing.test","envelope_from":"pay@zapa-billing.test"}`, env.domA)), http.StatusOK, "simulate lookalike")
	if !strings.Contains(lookBody, `"match_type":"lookalike_domain"`) {
		t.Fatalf("expected lookalike_domain in simulator output: %s", lookBody)
	}
	wantStatus(t, authedReq(t, env.ts, http.MethodDelete, fmt.Sprintf("/admin/antibec/vips/%d", vip.ID), sess, csrf, ""), http.StatusOK, "delete vip")
	assertAdminAntiBECUI(t, env, sess, csrf)
}

func assertAdminAntiBECUI(t *testing.T, env *adminZAPTestEnv, sess, csrf string) {
	t.Helper()
	page := wantBody(t, authedGET(t, env.ts, "/admin/ui/antibec", sess), http.StatusOK, "ui antibec page")
	if !strings.Contains(page, "External Sender Banner &amp; Anti-BEC") && !strings.Contains(page, "External Sender Banner") {
		t.Fatalf("ui antibec page missing heading")
	}
	save := htmxPOST(t, env.ts, "/admin/ui/antibec/policy", sess, csrf, url.Values{
		"_csrf": {csrf}, "scope_type": {"global"}, "scope_id": {"0"},
		"external_tag_enabled": {"1"}, "bec_enabled": {"1"}, "auto_protect_directory": {"1"},
		"protect_own_domains": {"1"}, "vip_action": {"junk"}, "lookalike_action": {"quarantine"},
		"lookalike_max_distance": {"1"},
	})
	defer closeBodyReader(t, save.Body)
	raw, err := io.ReadAll(save.Body)
	if err != nil || save.StatusCode != http.StatusOK || !strings.Contains(string(raw), "Anti-BEC policy saved") {
		t.Fatalf("ui save policy failed: status=%d err=%v body=%s", save.StatusCode, err, string(raw))
	}
}
