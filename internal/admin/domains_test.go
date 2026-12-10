package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/directory"
)

// authedGET issues a GET carrying the session cookie and returns the response.
func authedGET(t *testing.T, ts *httptest.Server, path, session string) *http.Response {
	t.Helper()
	req := newRequest(t, "GET", ts.URL+path, nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// authedPOST issues a POST carrying the session and CSRF cookies plus the CSRF
// header.
func authedPOST(t *testing.T, ts *httptest.Server, path, session, csrf, body string) *http.Response {
	t.Helper()
	req := newRequest(t, "POST", ts.URL+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	req.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrf})
	req.Header.Set(csrfHeader, csrf)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// TestAdminListDomains proves a system admin lists every domain.
func TestAdminListDomains(t *testing.T) {
	d := &fakeDir{
		authOK:  true,
		uid:     7,
		roles:   []directory.AdminRole{{Role: directory.AdminSystem}},
		domains: []directory.DomainInfo{{ID: 1, Name: "hermex.test", OrgID: 0}},
	}
	ts := adminServer(t, d)
	session, _ := loginCookies(t, ts)

	unauth := authedGET(t, ts, "/admin/domains", "invalid-session")
	wantStatus(t, unauth, http.StatusUnauthorized, "unauthenticated domains GET")

	resp := authedGET(t, ts, "/admin/domains", session)
	body := wantBody(t, resp, http.StatusOK, "list domains")
	if !strings.Contains(body, "hermex.test") {
		t.Errorf("list body = %s, want the domain", body)
	}
}

// TestAdminListDomainsScopeFiltered proves the domain list is scope-filtered: a
// domain admin sees only its own domain, never another's. The filter must not
// leak out-of-scope rows.
func TestAdminListDomainsScopeFiltered(t *testing.T) {
	d := &fakeDir{
		authOK:  true,
		uid:     7,
		roles:   []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}},
		domains: []directory.DomainInfo{{ID: 1, Name: "acme.test"}, {ID: 2, Name: "other.test"}},
	}
	ts := adminServer(t, d)
	session, _ := loginCookies(t, ts)

	resp := authedGET(t, ts, "/admin/domains", session)
	body := wantBody(t, resp, http.StatusOK, "scope-filtered domains")
	if !strings.Contains(body, "acme.test") || strings.Contains(body, "other.test") {
		t.Errorf("domain admin saw out-of-scope domains: %s", body)
	}
}

// TestAdminGetDomain proves a system admin reads one domain's full record,
// including its user counts.
func TestAdminGetDomain(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}},
		domainDetail: directory.DomainDetail{ID: 1, Name: "acme.test", MaxUser: 50, ActiveUsers: 3},
	}
	ts := adminServer(t, d)
	session, _ := loginCookies(t, ts)
	resp := authedGET(t, ts, "/admin/domains/1", session)
	body := wantBody(t, resp, http.StatusOK, "get domain")
	if !strings.Contains(body, "acme.test") || !strings.Contains(body, "\"ActiveUsers\":3") {
		t.Errorf("get domain body = %s, want the detail with counts", body)
	}
}

// TestAdminGetDomainScoped proves the single-domain read is scope-gated: a domain
// admin reads its own domain but is refused another's.
func TestAdminGetDomainScoped(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 7,
		perms:        []directory.Permission{{Name: directory.PermDomainAdmin, Params: "1"}},
		domainDetail: directory.DomainDetail{ID: 1, Name: "acme.test"},
	}
	ts := adminServer(t, d)
	session, _ := loginCookies(t, ts)
	if s := statusOf(authedGET(t, ts, "/admin/domains/1", session)); s == http.StatusForbidden {
		t.Errorf("domain admin denied read of own domain (403)")
	}
	if s := statusOf(authedGET(t, ts, "/admin/domains/2", session)); s != http.StatusForbidden {
		t.Errorf("domain admin read of other domain = %d, want 403", s)
	}
}

// TestAdminUpdateDomain proves a system admin edits a domain and that the update
// is a read-merge: a field omitted from the request keeps its current value
// rather than being zeroed.
func TestAdminUpdateDomain(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}},
		domainDetail: directory.DomainDetail{ID: 1, Name: "acme.test", Title: "Keep Me", Tel: "555"},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	resp := authedReq(t, ts, "PUT", "/admin/domains/1", session, csrf, `{"status":1,"maxUser":50}`)
	wantStatus(t, resp, http.StatusNoContent, "update domain")
	if d.updatedDomain != 1 || d.updateDomainArg.Status != 1 || d.updateDomainArg.MaxUser != 50 {
		t.Errorf("update arg = %+v, want status 1 / maxUser 50", d.updateDomainArg)
	}
	if d.updateDomainArg.Title != "Keep Me" || d.updateDomainArg.Tel != "555" {
		t.Errorf("read-merge zeroed an omitted field: %+v", d.updateDomainArg)
	}
}

// TestAdminUpdateDomainPlusAddressingAndMTASTS proves the API updates Plus Addressing,
// MTA-STS, and Sieve rule mode with read-merge preserving unpassed fields.
func TestAdminUpdateDomainPlusAddressingAndMTASTS(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}},
		domainDetail: directory.DomainDetail{
			ID: 1, Name: "acme.test", Title: "Keep Me", PlusAddressing: true, MTASTSEnabled: false, SieveRuleMode: directory.SieveRuleModeSieveFirst,
		},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	wantStatus(t, authedReq(t, ts, "PUT", "/admin/domains/1", session, csrf, `{"sieveRuleMode":"invalid"}`),
		http.StatusBadRequest, "reject bogus sieveRuleMode")
	resp := authedReq(t, ts, "PUT", "/admin/domains/1", session, csrf, `{"plusAddressing":false,"mtaSTSEnabled":true,"wkdEnabled":true,"daneEnabled":true,"sieveRuleMode":"rules_first"}`)
	wantStatus(t, resp, http.StatusNoContent, "update domain plus/mta-sts/wkd/dane/sieve")
	if d.updatedDomain != 1 || d.updateDomainArg.PlusAddressing || !d.updateDomainArg.MTASTSEnabled || !d.updateDomainArg.WKDEnabled || !d.updateDomainArg.DANEEnabled || d.updateDomainArg.SieveRuleMode != directory.SieveRuleModeRulesFirst {
		t.Errorf("update arg = %+v, want PlusAddressing=false, MTASTSEnabled=true, WKDEnabled=true, DANEEnabled=true, SieveRuleMode=rules_first", d.updateDomainArg)
	}
	if d.updateDomainArg.Title != "Keep Me" {
		t.Errorf("read-merge zeroed title: %+v", d.updateDomainArg)
	}
}

// TestAdminUpdateDomainNotFound proves editing an unknown domain is a 404.
func TestAdminUpdateDomainNotFound(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}},
		getDomainMissing: true,
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	if s := statusOf(authedReq(t, ts, "PUT", "/admin/domains/9", session, csrf, `{"status":1}`)); s != http.StatusNotFound {
		t.Errorf("update unknown domain = %d, want 404", s)
	}
}

// TestAdminUpdateDomainReadOnly proves domain edit requires full system authority:
// a read-only system admin is refused.
func TestAdminUpdateDomainReadOnly(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 7,
		perms:        []directory.Permission{{Name: directory.PermSystemAdminRO}},
		domainDetail: directory.DomainDetail{ID: 1, Name: "acme.test"},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	if s := statusOf(authedReq(t, ts, "PUT", "/admin/domains/1", session, csrf, `{"status":1}`)); s != http.StatusForbidden {
		t.Errorf("read-only admin domain edit = %d, want 403", s)
	}
	if d.updatedDomain != 0 {
		t.Errorf("a read-only admin updated domain %d: %+v", d.updatedDomain, d.updateDomainArg)
	}
}

// TestAdminCreateDomain proves a system admin provisions a domain whose homedir
// is derived through the Paths deriver.
func TestAdminCreateDomain(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}}}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	resp := authedPOST(t, ts, "/admin/domains", session, csrf, `{"name":"new.test"}`)
	wantStatus(t, resp, http.StatusCreated, "create domain")
	if d.createdDomain != "new.test" {
		t.Errorf("created domain %q, want new.test", d.createdDomain)
	}
	if !strings.HasSuffix(d.createdHomedir, "/dom/new.test") {
		t.Errorf("homedir %q not derived through Paths", d.createdHomedir)
	}
}

// TestAdminCreateDomainWithMaxUser proves the create endpoint applies a posted
// user limit to the new domain.
func TestAdminCreateDomainWithMaxUser(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}}}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	resp := authedPOST(t, ts, "/admin/domains", session, csrf, `{"name":"new.test","maxUser":25}`)
	wantStatus(t, resp, http.StatusCreated, "create domain with maxUser")
	if d.createdDomain != "new.test" || d.updatedDomain != 42 || d.updateDomainArg.MaxUser != 25 {
		t.Errorf("create+limit = domain %q, updated id %d, maxUser %d; want new.test / 42 / 25",
			d.createdDomain, d.updatedDomain, d.updateDomainArg.MaxUser)
	}
}

// TestAdminCreateDomainRefusesANegativeLimit sends a negative user limit. It was
// skipped as "no limit" after the domain was created; now it is a 400 and no
// domain exists.
func TestAdminCreateDomainRefusesANegativeLimit(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}}}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	wantStatus(t, authedPOST(t, ts, "/admin/domains", session, csrf, `{"name":"new.test","maxUser":-5}`),
		http.StatusBadRequest, "negative limit")
	wantEq(t, d.createdDomain, "", "a domain created despite the refused limit")
}

// TestAdminCreateDomainNeedsCSRF proves the create route is CSRF-protected: a
// POST with the session but no CSRF header is refused (and provisions nothing).
func TestAdminCreateDomainNeedsCSRF(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}}}
	ts := adminServer(t, d)
	session, _ := loginCookies(t, ts)

	req := newRequest(t, "POST", ts.URL+"/admin/domains", strings.NewReader(`{"name":"x.test"}`))
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	wantStatus(t, resp, http.StatusForbidden, "create without CSRF")
	if d.createdDomain != "" {
		t.Errorf("a CSRF-less request still provisioned %q", d.createdDomain)
	}
}
