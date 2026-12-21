package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/oxcfg"
)

func outlookSyncTestDir() *fakeDir {
	d := systemAdminDir()
	d.knownUsers = map[string]directory.UserDetail{
		"alice@dom1.test": {ID: 10, Username: "alice@dom1.test", DomainID: 1, Maildir: "/mail/alice"},
		"bob@dom2.test":   {ID: 11, Username: "bob@dom2.test", DomainID: 2, Maildir: "/mail/bob"},
	}
	return d
}

type testAdminAuth struct {
	session string
	csrf    string
}

func authForPerms(t *testing.T, ts *httptest.Server, d *fakeDir, perms ...directory.Permission) testAdminAuth {
	t.Helper()
	d.roles = nil
	d.perms = perms
	session, csrf := loginCookies(t, ts)
	return testAdminAuth{session: session, csrf: csrf}
}

func apiDoJSON(t *testing.T, ts *httptest.Server, method, path string, auth testAdminAuth, body string) *http.Response {
	t.Helper()
	req := newRequest(t, method, ts.URL+path, strings.NewReader(body))
	if auth.session != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: auth.session})
	}
	if auth.csrf != "" && method != http.MethodGet && method != http.MethodHead {
		req.AddCookie(&http.Cookie{Name: csrfCookie, Value: auth.csrf})
		req.Header.Set("X-CSRF-Token", auth.csrf)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	mustNoErr(t, err, method+" "+path)
	return resp
}

func TestOutlookSyncRBACMatrix(t *testing.T) {
	d := outlookSyncTestDir()
	ts := adminServer(t, d)

	unauth := apiDoJSON(t, ts, http.MethodGet, "/admin/users/alice@dom1.test/search-folders", testAdminAuth{}, "")
	wantStatus(t, unauth, http.StatusUnauthorized, "unauth GET search-folders")

	assertHelpdeskOutlookSyncRBAC(t, ts, d)
	assertReadOnlyAndDomainOutlookSyncRBAC(t, ts, d)
}

func assertHelpdeskOutlookSyncRBAC(t *testing.T, ts *httptest.Server, d *fakeDir) {
	t.Helper()
	tok := authForPerms(t, ts, d, directory.Permission{Name: directory.PermResetPasswd})
	for _, p := range []string{"/search-folders", "/quick-steps", "/categories"} {
		wantStatus(t, apiDoJSON(t, ts, http.MethodGet, "/admin/users/alice@dom1.test"+p, tok, ""), http.StatusOK, "helpdesk GET "+p)
	}
	wantStatus(t, apiDoJSON(t, ts, http.MethodPost, "/admin/users/alice@dom1.test/search-folders", tok, `{"name":"Denied"}`), http.StatusForbidden, "helpdesk POST search-folder")
	wantStatus(t, apiDoJSON(t, ts, http.MethodPost, "/admin/users/alice@dom1.test/quick-steps", tok, `{"name":"Denied","actions":[{"type":"mark_read"}]}`), http.StatusForbidden, "helpdesk POST quick-step")
	wantStatus(t, apiDoJSON(t, ts, http.MethodPut, "/admin/users/alice@dom1.test/categories", tok, `{"categories":[{"name":"X","color_index":0}]}`), http.StatusForbidden, "helpdesk PUT categories")
}

func assertReadOnlyAndDomainOutlookSyncRBAC(t *testing.T, ts *httptest.Server, d *fakeDir) {
	t.Helper()
	roTok := authForPerms(t, ts, d, directory.Permission{Name: directory.PermSystemAdminRO})
	wantStatus(t, apiDoJSON(t, ts, http.MethodGet, "/admin/users/alice@dom1.test/categories", roTok, ""), http.StatusOK, "SystemAdminRO GET categories")
	wantStatus(t, apiDoJSON(t, ts, http.MethodPut, "/admin/users/alice@dom1.test/categories", roTok, `{"categories":[{"name":"X","color_index":0}]}`), http.StatusForbidden, "SystemAdminRO PUT categories")

	domTok := authForPerms(t, ts, d, directory.Permission{Name: directory.PermDomainAdmin, Params: "1"})
	wantStatus(t, apiDoJSON(t, ts, http.MethodGet, "/admin/users/alice@dom1.test/search-folders", domTok, ""), http.StatusOK, "DomainAdmin own GET")
	wantStatus(t, apiDoJSON(t, ts, http.MethodPost, "/admin/users/alice@dom1.test/search-folders", domTok, `{"name":"Own"}`), http.StatusCreated, "DomainAdmin own POST")
	wantStatus(t, apiDoJSON(t, ts, http.MethodGet, "/admin/users/bob@dom2.test/search-folders", domTok, ""), http.StatusForbidden, "DomainAdmin foreign GET")
	wantStatus(t, apiDoJSON(t, ts, http.MethodPost, "/admin/users/bob@dom2.test/search-folders", domTok, `{"name":"Foreign"}`), http.StatusForbidden, "DomainAdmin foreign POST")
}

func TestOutlookSyncRESTCRUDAndValidation(t *testing.T) {
	d := outlookSyncTestDir()
	ts := adminServer(t, d)
	tok := authForPerms(t, ts, d, directory.Permission{Name: directory.PermSystemAdmin})

	assertOutlookSyncValidationErrors(t, ts, tok)
	assertSearchFolderRESTCRUD(t, ts, tok)
	assertQuickStepRESTCRUD(t, ts, tok)
	assertCategoryRESTCRUD(t, ts, tok)
}

func assertOutlookSyncValidationErrors(t *testing.T, ts *httptest.Server, tok testAdminAuth) {
	t.Helper()
	wantStatus(t, apiDoJSON(t, ts, http.MethodPost, "/admin/users/alice@dom1.test/search-folders", tok, `{"name":"   "}`), http.StatusBadRequest, "blank search folder name")
	wantStatus(t, apiDoJSON(t, ts, http.MethodPost, "/admin/users/alice@dom1.test/quick-steps", tok, `{"name":"Bad","actions":[{"type":"exec"}]}`), http.StatusBadRequest, "bad quick step action")
	wantStatus(t, apiDoJSON(t, ts, http.MethodPost, "/admin/users/alice@dom1.test/quick-steps", tok, `{"name":"Bad","actions":[{"type":"move"}]}`), http.StatusBadRequest, "move missing target")
	wantStatus(t, apiDoJSON(t, ts, http.MethodPut, "/admin/users/alice@dom1.test/categories", tok, `{"categories":[{"name":"a,b","color_index":0}]}`), http.StatusBadRequest, "comma category name")
	wantStatus(t, apiDoJSON(t, ts, http.MethodPut, "/admin/users/alice@dom1.test/categories", tok, `{"categories":[{"name":"BadColor","color_index":99}]}`), http.StatusBadRequest, "bad color index")
	wantStatus(t, apiDoJSON(t, ts, http.MethodPut, "/admin/users/alice@dom1.test/categories", tok, `{"categories":[{"name":"BadShortcut","color_index":0,"keyboard_shortcut":99}]}`), http.StatusBadRequest, "bad shortcut")
}

func assertSearchFolderRESTCRUD(t *testing.T, ts *httptest.Server, tok testAdminAuth) {
	t.Helper()
	resp := apiDoJSON(t, ts, http.MethodPost, "/admin/users/alice@dom1.test/search-folders", tok, `{"name":"Invoices","subject":"inv"}`)
	body := wantBody(t, resp, http.StatusCreated, "POST search-folder")
	var sf struct {
		ID int64 `json:"id"`
	}
	mustNoErr(t, json.Unmarshal([]byte(body), &sf), "unmarshal search folder")
	idStr := strconv.FormatInt(sf.ID, 10)
	wantStatus(t, apiDoJSON(t, ts, http.MethodPut, "/admin/users/alice@dom1.test/search-folders/"+idStr, tok, `{"name":"Bills","subject":"bill"}`), http.StatusOK, "PUT search-folder")
	listBody := wantBody(t, apiDoJSON(t, ts, http.MethodGet, "/admin/users/alice@dom1.test/search-folders", tok, ""), http.StatusOK, "GET search-folders")
	wantContains(t, listBody, "Bills", "updated search folder name")
	wantStatus(t, apiDoJSON(t, ts, http.MethodDelete, "/admin/users/alice@dom1.test/search-folders/"+idStr, tok, ""), http.StatusNoContent, "DELETE search-folder")
	wantStatus(t, apiDoJSON(t, ts, http.MethodDelete, "/admin/users/alice@dom1.test/search-folders/"+idStr, tok, ""), http.StatusNotFound, "DELETE missing search-folder")
}

func assertQuickStepRESTCRUD(t *testing.T, ts *httptest.Server, tok testAdminAuth) {
	t.Helper()
	resp := apiDoJSON(t, ts, http.MethodPost, "/admin/users/alice@dom1.test/quick-steps", tok, `{"name":"Triage","ordinal":1,"actions":[{"type":"mark_read"},{"type":"archive"}]}`)
	body := wantBody(t, resp, http.StatusCreated, "POST quick-step")
	var qs oxcfg.QuickStep
	mustNoErr(t, json.Unmarshal([]byte(body), &qs), "unmarshal quick step")
	idStr := strconv.FormatInt(qs.ID, 10)
	wantStatus(t, apiDoJSON(t, ts, http.MethodPut, "/admin/users/alice@dom1.test/quick-steps/"+idStr, tok, `{"name":"Triage2","ordinal":2,"actions":[{"type":"mark_unread"}]}`), http.StatusOK, "PUT quick-step")
	listBody := wantBody(t, apiDoJSON(t, ts, http.MethodGet, "/admin/users/alice@dom1.test/quick-steps", tok, ""), http.StatusOK, "GET quick-steps")
	wantContains(t, listBody, "Triage2", "updated quick step name")
	wantStatus(t, apiDoJSON(t, ts, http.MethodDelete, "/admin/users/alice@dom1.test/quick-steps/"+idStr, tok, ""), http.StatusNoContent, "DELETE quick-step")
}

func assertCategoryRESTCRUD(t *testing.T, ts *httptest.Server, tok testAdminAuth) {
	t.Helper()
	body := wantBody(t, apiDoJSON(t, ts, http.MethodPut, "/admin/users/alice@dom1.test/categories", tok, `{"categories":[{"name":"VIP","color_index":-1,"keyboard_shortcut":4}]}`), http.StatusOK, "PUT categories")
	wantContains(t, body, "VIP", "saved category")
	getBody := wantBody(t, apiDoJSON(t, ts, http.MethodGet, "/admin/users/alice@dom1.test/categories", tok, ""), http.StatusOK, "GET categories")
	wantContains(t, getBody, `"keyboard_shortcut":4`, "saved shortcut")
}

func TestOutlookSyncUIAuthCSRFAndRender(t *testing.T) {
	d := outlookSyncTestDir()
	ts := adminServer(t, d)

	req := newRequest(t, http.MethodGet, ts.URL+"/admin/ui/users/alice@dom1.test/outlook-sync", nil)
	unauth, err := noRedirectClient().Do(req)
	mustNoErr(t, err, "unauth UI GET")
	wantStatus(t, unauth, http.StatusSeeOther, "unauth UI GET redirect")

	session, csrf := loginCookies(t, ts)
	page := wantBody(t, authedGET(t, ts, "/admin/ui/users/alice@dom1.test/outlook-sync", session), http.StatusOK, "UI GET page")
	wantContains(t, page, "user-outlook-sync-panel", "panel rendered")

	noCSRF := newRequest(t, http.MethodPost, ts.URL+"/admin/ui/users/alice@dom1.test/search-folders", bytes.NewBufferString("name=NoCSRF"))
	noCSRF.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	noCSRF.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	csrfResp, cErr := http.DefaultClient.Do(noCSRF)
	mustNoErr(t, cErr, "no-CSRF POST")
	wantStatus(t, csrfResp, http.StatusForbidden, "missing CSRF rejected")

	okBody := wantBody(t, htmxPOST(t, ts, "/admin/ui/users/alice@dom1.test/search-folders", session, csrf, url.Values{"name": {"UI Search"}, "subject": {"hello"}}), http.StatusOK, "UI POST search-folder")
	wantContains(t, okBody, "UI Search", "UI created search folder")

	// Helpdesk (PermResetPasswd) can view UI without write forms, and POST is 403.
	d.roles = nil
	d.perms = []directory.Permission{{Name: directory.PermResetPasswd}}
	hdSession, hdCSRF := loginCookies(t, ts)
	hdPage := wantBody(t, authedGET(t, ts, "/admin/ui/users/alice@dom1.test/outlook-sync", hdSession), http.StatusOK, "helpdesk UI GET")
	wantContains(t, hdPage, "user-outlook-sync-panel", "helpdesk panel rendered")
	if strings.Contains(hdPage, `hx-post="/admin/ui/users/alice@dom1.test/search-folders"`) {
		t.Fatalf("helpdesk UI must not render write form")
	}
	wantStatus(t, htmxPOST(t, ts, "/admin/ui/users/alice@dom1.test/search-folders", hdSession, hdCSRF, url.Values{"name": {"Denied"}}), http.StatusForbidden, "helpdesk UI POST denied")
}
