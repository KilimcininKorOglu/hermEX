package admin

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func TestAdminItemVersioningRESTAndAuth(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}}}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	unauth := authedGET(t, ts, "/admin/item-version-settings", "bad-cookie")
	wantStatus(t, unauth, http.StatusUnauthorized, "unauth GET item-version-settings")

	resp := authedPUT(t, ts, "/admin/item-version-settings", session, csrf,
		`{"enabled":true,"include_personal":true,"require_lock":true,"max_revisions_per_item":25,"retention_days":60}`)
	body := wantBody(t, resp, http.StatusOK, "PUT item-version-settings")
	if !strings.Contains(body, `"require_lock":true`) || !strings.Contains(body, `"max_revisions_per_item":25`) {
		t.Fatalf("unexpected PUT body: %s", body)
	}

	bad := authedPUT(t, ts, "/admin/item-version-settings", session, csrf, `{"max_revisions_per_item":999}`)
	wantStatus(t, bad, http.StatusBadRequest, "out-of-range max_revisions_per_item")

	missingTarget := authedGET(t, ts, "/admin/item-versions/revisions?message_id=1", session)
	wantStatus(t, missingTarget, http.StatusBadRequest, "missing mailbox/domain")

	domDir := &fakeDir{authOK: true, uid: 8, roles: []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}}}
	domTS := adminServer(t, domDir)
	domSess, domCSRF := loginCookies(t, domTS)
	wantStatus(t, authedGET(t, domTS, "/admin/item-version-settings", domSess), http.StatusForbidden, "domain admin GET")
	wantStatus(t, authedPUT(t, domTS, "/admin/item-version-settings", domSess, domCSRF, `{"require_lock":true}`), http.StatusForbidden, "domain admin PUT")
}

func TestUIItemVersioningPanel(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}}}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	page := authedGET(t, ts, "/admin/ui/settings", session)
	pageBody := wantBody(t, page, http.StatusOK, "settings page with item versioning")
	if !strings.Contains(pageBody, `/admin/ui/item-versioning/settings`) {
		t.Fatal("settings page missing item versioning form")
	}

	saveResp := htmxPOST(t, ts, "/admin/ui/item-versioning/settings", session, csrf, url.Values{
		"item_ver_enabled":       {"1"},
		"item_ver_require_lock":  {"1"},
		"max_revisions_per_item": {"30"},
		"retention_days":         {"45"},
	})
	saveBody := wantBody(t, saveResp, http.StatusOK, "UI save item versioning")
	if !strings.Contains(saveBody, `value="30"`) || !strings.Contains(saveBody, `value="45"`) {
		t.Fatalf("saved panel missing expected values: %s", saveBody)
	}
}
