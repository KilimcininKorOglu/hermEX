package admin

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func TestLMTPSettingsAPIRBACEmptySliceAndUI(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}}}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	raw := wantBody(t, authedGET(t, ts, "/admin/lmtp/settings", session), http.StatusOK, "GET lmtp settings")
	if !strings.Contains(raw, `"allowed_cidrs":[]`) {
		t.Fatalf("empty allowed_cidrs JSON = %s, want []", raw)
	}
	badResp := authedPUT(t, ts, "/admin/lmtp/settings", session, csrf, `{"enabled":true,"allowed_cidrs":["bad"]}`)
	closeBody(t, badResp.Body)
	wantStatus(t, badResp, http.StatusBadRequest, "invalid cidr rejected")

	okJSON := `{"enabled":true,"auth_required":false,"require_tls":true,"allowed_cidrs":["127.0.0.1/32"]}`
	okResp := authedPUT(t, ts, "/admin/lmtp/settings", session, csrf, okJSON)
	closeBody(t, okResp.Body)
	wantStatus(t, okResp, http.StatusOK, "valid lmtp saved")

	panel := wantBody(t, htmxPOST(t, ts, "/admin/ui/settings/lmtp", session, csrf, url.Values{
		"lmtp_enabled":       {"1"},
		"lmtp_auth_required": {"1"},
		"lmtp_require_tls":   {"1"},
		"lmtp_allowed_cidrs": {"127.0.0.1/32, 10.10.0.0/16"},
	}), http.StatusOK, "UI save lmtp")
	wantContains(t, panel, "LMTP settings saved", "UI confirmation shown")

	dDom := &fakeDir{authOK: true, uid: 9, roles: []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}}}
	tsDom := adminServer(t, dDom)
	domSess, domCSRF := loginCookies(t, tsDom)
	domResp := authedPUT(t, tsDom, "/admin/lmtp/settings", domSess, domCSRF, okJSON)
	closeBody(t, domResp.Body)
	wantStatus(t, domResp, http.StatusForbidden, "domain admin denied")
}
