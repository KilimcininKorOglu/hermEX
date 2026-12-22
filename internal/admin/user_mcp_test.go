package admin

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func TestAdminUserMCPRESTAndRBAC(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}},
		userMCPTokens: []directory.UserMCPTokenInfo{{
			ID: 12, UserID: 2, Username: "alice@acme.test", Name: "AI", Prefix: "hxumcp_abc",
			Scopes: []string{directory.UserMCPScopeMailRead},
		}},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	wantStatus(t, authedGET(t, ts, "/admin/user-mcp-settings", "bad-cookie"), http.StatusUnauthorized, "unauth GET user-mcp-settings")

	resp := authedPUT(t, ts, "/admin/user-mcp-settings", session, csrf,
		`{"enabled":true,"allow_send":true,"allow_shared":false,"allow_public_folders":true,"rate_limit_per_min":120,"max_token_ttl_days":30,"max_body_bytes":16384}`)
	body := wantBody(t, resp, http.StatusOK, "PUT user-mcp-settings")
	if !strings.Contains(body, `"allow_send":true`) || !strings.Contains(body, `"rate_limit_per_min":120`) {
		t.Fatalf("unexpected PUT body: %s", body)
	}
	wantStatus(t, authedPUT(t, ts, "/admin/user-mcp-settings", session, csrf, `{"rate_limit_per_min":9999}`), http.StatusBadRequest, "out-of-range rate limit")

	listBody := wantBody(t, authedGET(t, ts, "/admin/user-mcp-tokens", session), http.StatusOK, "GET user-mcp-tokens")
	if !strings.Contains(listBody, `"hxumcp_abc"`) {
		t.Fatalf("expected token prefix in list: %s", listBody)
	}
	wantStatus(t, authedDELETE(t, ts, "/admin/user-mcp-tokens/12", session, csrf, ""), http.StatusOK, "DELETE user-mcp-tokens/12")
	wantStatus(t, authedDELETE(t, ts, "/admin/user-mcp-tokens/12", session, csrf, ""), http.StatusNotFound, "DELETE already revoked token")

	assertDomainAdminDeniedUserMCP(t)
}

func assertDomainAdminDeniedUserMCP(t *testing.T) {
	t.Helper()
	domDir := &fakeDir{authOK: true, uid: 8, roles: []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}}}
	domTS := adminServer(t, domDir)
	domSess, domCSRF := loginCookies(t, domTS)
	wantStatus(t, authedGET(t, domTS, "/admin/user-mcp-settings", domSess), http.StatusForbidden, "domain admin GET settings")
	wantStatus(t, authedPUT(t, domTS, "/admin/user-mcp-settings", domSess, domCSRF, `{"allow_send":true}`), http.StatusForbidden, "domain admin PUT settings")
	wantStatus(t, authedGET(t, domTS, "/admin/user-mcp-tokens", domSess), http.StatusForbidden, "domain admin GET tokens")
}

func TestUIUserMCPPanelAndRevoke(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}},
		userMCPTokens: []directory.UserMCPTokenInfo{{
			ID: 55, UserID: 3, Username: "bob@acme.test", Name: "Desktop", Prefix: "hxumcp_bob",
			Scopes: []string{directory.UserMCPScopeMailRead, directory.UserMCPScopeTasksRead},
		}},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	page := wantBody(t, authedGET(t, ts, "/admin/ui/settings", session), http.StatusOK, "settings page with user mcp")
	if !strings.Contains(page, `/admin/ui/user-mcp/settings`) || !strings.Contains(page, `hxumcp_bob`) {
		t.Fatal("settings page missing user mcp panel or token row")
	}
	saveBody := wantBody(t, htmxPOST(t, ts, "/admin/ui/user-mcp/settings", session, csrf, url.Values{
		"user_mcp_enabled":              {"1"},
		"user_mcp_allow_shared":         {"1"},
		"user_mcp_allow_public_folders": {"1"},
		"user_mcp_rate_limit_per_min":   {"90"},
		"user_mcp_max_token_ttl_days":   {"45"},
		"user_mcp_max_body_bytes":       {"32768"},
	}), http.StatusOK, "UI save user mcp")
	if !strings.Contains(saveBody, `value="90"`) || !strings.Contains(saveBody, `value="45"`) {
		t.Fatalf("saved panel missing expected values: %s", saveBody)
	}

	revBody := wantBody(t, htmxPOST(t, ts, "/admin/ui/user-mcp/tokens/55/revoke", session, csrf, url.Values{}), http.StatusOK, "UI revoke user mcp token")
	if strings.Contains(revBody, `hxumcp_bob`) {
		t.Fatalf("revoked token still listed: %s", revBody)
	}
}
