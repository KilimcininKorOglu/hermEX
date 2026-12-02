package admin

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"hermex/internal/directory"
)

// htmxPOST issues an htmx-style POST with the session and CSRF cookies plus the
// X-CSRF-Token header (the double-submit htmx sends).
func htmxPOST(t *testing.T, ts *httptest.Server, path, session, csrf string, form url.Values) *http.Response {
	t.Helper()
	req := newRequest(t, "POST", ts.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set(csrfHeader, csrf)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	req.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrf})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// TestUIUsersPage proves the users page lists users for a system admin.
func TestUIUsersPage(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}},
		users: []directory.UserInfo{{ID: 1, Username: "boss@hermex.test"}},
	}
	ts := adminServer(t, d)
	session, _ := loginCookies(t, ts)

	req := newRequest(t, "GET", ts.URL+"/admin/ui/users", nil)
	unauthResp, err := noRedirectClient().Do(req)
	mustNoErr(t, err, "unauth users request")
	wantStatus(t, unauthResp, http.StatusSeeOther, "unauthenticated users GET")

	resp := authedGET(t, ts, "/admin/ui/users", session)
	body := wantBody(t, resp, http.StatusOK, "users page")
	if !strings.Contains(body, "boss@hermex.test") || !strings.Contains(body, "Add user") {
		t.Errorf("users page missing the user or the create form: %s", body)
	}
}

// TestUIUsersPageRequiresSystem proves an org admin cannot view the users page.
func TestUIUsersPageRequiresSystem(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminOrg, ScopeID: 1}},
		users:        []directory.UserInfo{{ID: 1, Username: "boss@other.test"}},
		domainDetail: directory.DomainDetail{ID: 1, Name: "hermex.test"}}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	page := wantBody(t, authedGET(t, ts, "/admin/ui/users", session), http.StatusForbidden, "org-admin users page")
	if strings.Contains(page, "boss@other.test") {
		t.Error("the refused users page lists a user")
	}
	wantStatus(t, authedGET(t, ts, "/admin/ui/user-create-fields?domain=1", session), http.StatusForbidden, "org-admin prefill")
	wantStatus(t, htmxPOST(t, ts, "/admin/ui/users", session, csrf,
		url.Values{"local": {"new"}, "domain": {"1"}, "password": {"pw"}, "displayname": {"New User"}}), http.StatusForbidden, "org-admin create")
	if d.createdUser != "" {
		t.Errorf("a refused create provisioned %q", d.createdUser)
	}
}

// TestUICreateUser proves the management form creates a user from the local part
// and the selected domain, sets initial GAL properties, and returns the panel.
func TestUICreateUser(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}},
		domainDetail: directory.DomainDetail{ID: 1, Name: "hermex.test", Title: "HermesDNS"},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	resp := htmxPOST(t, ts, "/admin/ui/users", session, csrf,
		url.Values{"local": {"new"}, "domain": {"1"}, "password": {"pw"}, "givenname": {"New"}, "surname": {"User"}})
	body := wantBody(t, resp, http.StatusOK, "create user")
	if d.createdUser != "new@hermex.test" {
		t.Errorf("created user %q, want new@hermex.test", d.createdUser)
	}
	if d.setPropsUser != "new@hermex.test" || d.setProps[directory.PropDisplayName] != "New User" ||
		d.setProps[directory.PropGivenName] != "New" || d.setProps[directory.PropSurname] != "User" ||
		d.setProps[directory.PropCompanyName] != "HermesDNS" {
		t.Errorf("setProps = user %q %v, want full GAL profile", d.setPropsUser, d.setProps)
	}
	if !strings.Contains(body, `id="users-panel"`) {
		t.Errorf("response is not the users panel fragment: %s", body)
	}
}

// TestUICreateUserAppliesDefaults proves the create form's per-user fields are
// applied: the language and service toggles via UpdateUser, the quota via the
// store. An unchecked toggle is applied as off.
func TestUICreateUserAppliesDefaults(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}},
		domainDetail: directory.DomainDetail{ID: 1, Name: "hermex.test"},
	}
	store := &fakeStore{}
	ts := adminServerStore(t, d, store)
	session, csrf := loginCookies(t, ts)

	resp := htmxPOST(t, ts, "/admin/ui/users", session, csrf, url.Values{
		"local": {"new"}, "domain": {"1"}, "password": {"pw"}, "displayname": {"New User"},
		"lang": {"tr"}, "pop3_imap": {"on"}, "web": {"on"}, "storagemb": {"100"},
	})
	wantStatus(t, resp, http.StatusOK, "create user defaults")
	if d.createdUser != "new@hermex.test" {
		t.Fatalf("created user %q, want new@hermex.test", d.createdUser)
	}
	if d.updateUser.Lang != "tr" || !d.updateUser.POP3IMAP || !d.updateUser.Web || d.updateUser.SMTP {
		t.Errorf("applied settings = %+v, want lang tr / POP3IMAP+Web on / SMTP off", d.updateUser)
	}
	if store.setQuotaDir == "" || store.setQuotaVal.StorageKB != 100*1024 {
		t.Errorf("quota = dir %q %+v, want 100 MiB (102400 KiB) storage", store.setQuotaDir, store.setQuotaVal)
	}
}

// TestUICreateUserPrefill proves the domain selector's htmx endpoint returns the
// pre-fill fields for a domain's effective defaults.
func TestUICreateUserPrefill(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}},
		effectiveUserDefaults: directory.ResolvedUserDefaults{Lang: "tr", Web: true, StorageKB: 100 * 1024},
	}
	ts := adminServer(t, d)
	session, _ := loginCookies(t, ts)
	resp := authedGET(t, ts, "/admin/ui/user-create-fields?domain=1", session)
	body := wantBody(t, resp, http.StatusOK, "prefill")
	if !strings.Contains(body, `value="tr"`) || !strings.Contains(body, `name="web" checked`) || !strings.Contains(body, `value="100"`) {
		t.Errorf("prefill partial missing the effective-default values:\n%s", body)
	}
}

// TestUICreateUserNoCSRF proves the create form requires a CSRF token.
func TestUICreateUserNoCSRF(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}}}
	ts := adminServer(t, d)
	session, _ := loginCookies(t, ts)

	req := newRequest(t, "POST", ts.URL+"/admin/ui/users",
		strings.NewReader("local=x&domain=1&password=pw"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	wantStatus(t, resp, http.StatusForbidden, "create without CSRF")
	if d.createdUser != "" {
		t.Errorf("a CSRF-less create still provisioned %q", d.createdUser)
	}
}

// TestUICreateUserValidation proves missing password or name fields are
// reported in the panel without provisioning anything.
func TestUICreateUserValidation(t *testing.T) {
	for _, tc := range []struct {
		name string
		form url.Values
		want string
	}{
		{"missing-password", url.Values{"local": {"x"}, "domain": {"1"}}, "required"},
		{"missing-name", url.Values{"local": {"x"}, "domain": {"1"}, "password": {"pw"}}, "first and last name"},
		{"partial-name", url.Values{"local": {"x"}, "domain": {"1"}, "password": {"pw"}, "givenname": {"Alice"}}, "first and last name"},
	} {
		d := &fakeDir{
			authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}},
			domainDetail: directory.DomainDetail{ID: 1, Name: "hermex.test"},
		}
		ts := adminServer(t, d)
		session, csrf := loginCookies(t, ts)

		resp := htmxPOST(t, ts, "/admin/ui/users", session, csrf, tc.form)
		body := wantBody(t, resp, http.StatusOK, tc.name)
		if !strings.Contains(body, tc.want) {
			t.Errorf("%s: validation panel missing %q: %s", tc.name, tc.want, body)
		}
		if d.createdUser != "" {
			t.Errorf("%s: an invalid create still provisioned %q", tc.name, d.createdUser)
		}
	}
}
