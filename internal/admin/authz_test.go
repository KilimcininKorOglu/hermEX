package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/directory"
)

// authedReq issues an arbitrary-method request carrying the session and CSRF
// cookies plus the CSRF header, so a refusal is the authorization gate's, not the
// CSRF check's.
func authedReq(t *testing.T, ts *httptest.Server, method, path, session, csrf, body string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	req.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrf})
	req.Header.Set(csrfHeader, csrf)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// statusOf returns a response's status and closes its body.
func statusOf(resp *http.Response) int {
	if resp != nil && resp.Body != nil {
		if err := resp.Body.Close(); err != nil {
			panic("close response body: " + err.Error())
		}
	}
	if resp == nil {
		return 0
	}
	return resp.StatusCode
}

// TestDomainAdminScopedAccess proves a domain admin manages users in its own
// domain but is refused, both read and write, for another domain's users.
func TestDomainAdminScopedAccess(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 7,
		perms: []directory.Permission{{Name: directory.PermDomainAdmin, Params: "1"}},
		knownUsers: map[string]directory.UserDetail{
			"in@acme.test":   {Username: "in@acme.test", ID: 10, DomainID: 1},
			"out@other.test": {Username: "out@other.test", ID: 11, DomainID: 2},
		},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	unauth := authedReq(t, ts, "GET", "/admin/users/in@acme.test", "invalid-session", "", "")
	wantStatus(t, unauth, http.StatusUnauthorized, "unauthenticated access")

	// The own-domain requests must succeed, not merely avoid a 403: a 500 there
	// would leave the refusals below proving nothing about the scope.
	if s := statusOf(authedGET(t, ts, "/admin/users/in@acme.test", session)); s != http.StatusOK {
		t.Errorf("domain admin read of own-domain user = %d, want 200", s)
	}
	if s := statusOf(authedReq(t, ts, "PUT", "/admin/users/in@acme.test", session, csrf, `{}`)); s != http.StatusNoContent {
		t.Errorf("domain admin write of own-domain user = %d, want 204", s)
	}
	if s := statusOf(authedGET(t, ts, "/admin/users/out@other.test", session)); s != http.StatusForbidden {
		t.Errorf("domain admin read of other-domain user = %d, want 403", s)
	}
	if s := statusOf(authedReq(t, ts, "PUT", "/admin/users/out@other.test", session, csrf, `{}`)); s != http.StatusForbidden {
		t.Errorf("domain admin write of other-domain user = %d, want 403", s)
	}
}

// serverWideWrites are the panel writes that change the whole server: scoring,
// limits, retention windows, TLS, the relay queue and health targets. None of
// them belongs to one domain.
var serverWideWrites = []string{
	"/admin/ui/antispam/autoreply", "/admin/ui/antispam/digest", "/admin/ui/antispam/gateway",
	"/admin/ui/antispam/gateway/delete", "/admin/ui/antispam/greylist", "/admin/ui/antispam/greylist-timings",
	"/admin/ui/antispam/message-size", "/admin/ui/antispam/outbound", "/admin/ui/antispam/ratelimit",
	"/admin/ui/antispam/relay", "/admin/ui/antispam/retrain", "/admin/ui/antispam/settings",
	"/admin/ui/dkim/rotation-defaults",
	"/admin/ui/limits", "/admin/ui/limits/connections", "/admin/ui/limits/fetchpolicy",
	"/admin/ui/limits/loginlockout", "/admin/ui/limits/passwordpolicy", "/admin/ui/limits/requestrate", "/admin/ui/log-retention", "/admin/ui/log-spill",
	"/admin/ui/mailq/delete", "/admin/ui/mailq/retry", "/admin/ui/migration/pod-move", "/admin/ui/mtasts", "/admin/ui/recoverable-retention",
	"/admin/ui/reports/dmarc-sending", "/admin/ui/reports/retention", "/admin/ui/reports/tlsrpt-sending", "/admin/ui/spam-history/retention",
	"/admin/ui/status/targets", "/admin/ui/tls/acme/reconcile", "/admin/ui/tls/bimi-roots", "/admin/ui/tls/delete", "/admin/ui/tls/dns-providers", "/admin/ui/tls/mode", "/admin/ui/tls/upload",
}

// TestServerWideWritesNeedASystemAdmin sends every server-wide write as a
// domain administrator with a valid session and CSRF token. Each is refused
// with 403, so a domain admin cannot change what every other domain runs under.
func TestServerWideWritesNeedASystemAdmin(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}}}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	for _, path := range serverWideWrites {
		if s := statusOf(authedReq(t, ts, "POST", path, session, csrf, "")); s != http.StatusForbidden {
			t.Errorf("domain admin POST %s = %d, want 403", path, s)
		}
	}
}

// TestDomainAdminROReadOnly proves a read-only domain admin reads its domain's
// users but cannot write them.
func TestDomainAdminROReadOnly(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 7,
		perms:      []directory.Permission{{Name: directory.PermDomainAdminRO, Params: "1"}},
		knownUsers: map[string]directory.UserDetail{"u@acme.test": {Username: "u@acme.test", ID: 10, DomainID: 1}},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	if s := statusOf(authedGET(t, ts, "/admin/users/u@acme.test", session)); s != http.StatusOK {
		t.Errorf("read-only domain admin read of own-domain user = %d, want 200", s)
	}
	if s := statusOf(authedReq(t, ts, "PUT", "/admin/users/u@acme.test", session, csrf, `{}`)); s != http.StatusForbidden {
		t.Errorf("read-only domain admin write = %d, want 403", s)
	}
}

// TestDomainAdminAliasValueScope is the value-namespace boundary for a domain
// admin: editing an in-scope user, it may set an alias or alternative name only in
// a served domain it administers. A value in a foreign served domain is refused,
// otherwise the domain admin could alias one of its users to ceo@other.test and
// silently intercept that domain's mail and logins (the resolver matches inbound
// addresses over username/altname/alias). Bare alternative-login names carry no
// domain and stay allowed.
func TestDomainAdminAliasValueScope(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 7,
		perms:   []directory.Permission{{Name: directory.PermDomainAdmin, Params: "1"}},
		domains: []directory.DomainInfo{{ID: 1, Name: "acme.test"}, {ID: 2, Name: "other.test"}},
		knownUsers: map[string]directory.UserDetail{
			"in@acme.test": {Username: "in@acme.test", ID: 10, DomainID: 1},
		},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	// Own-domain alias: allowed (not refused by the value-scope gate).
	if s := statusOf(authedReq(t, ts, "PUT", "/admin/users/in@acme.test/aliases", session, csrf,
		`{"aliases":["sales@acme.test"]}`)); s == http.StatusForbidden {
		t.Errorf("domain admin own-domain alias refused (403)")
	}
	wantEq(t, strings.Join(d.setAliases, ","), "sales@acme.test", "the stored own-domain alias")
	// Foreign served-domain alias: refused, this is the interception boundary.
	if s := statusOf(authedReq(t, ts, "PUT", "/admin/users/in@acme.test/aliases", session, csrf,
		`{"aliases":["ceo@other.test"]}`)); s != http.StatusForbidden {
		t.Errorf("domain admin foreign-domain alias = %d, want 403", s)
	}
	wantEq(t, strings.Join(d.setAliases, ","), "sales@acme.test", "the aliases after the refused foreign alias")
	// Bare alternative-login name: allowed (no domain to claim).
	if s := statusOf(authedReq(t, ts, "PUT", "/admin/users/in@acme.test/altnames", session, csrf,
		`{"altnames":["ali"]}`)); s == http.StatusForbidden {
		t.Errorf("domain admin bare altname refused (403)")
	}
	wantEq(t, strings.Join(d.setAltnames, ","), "ali", "the stored bare altname")
	// Domain-qualified foreign altname: refused (it too feeds the resolver).
	if s := statusOf(authedReq(t, ts, "PUT", "/admin/users/in@acme.test/altnames", session, csrf,
		`{"altnames":["ceo@other.test"]}`)); s != http.StatusForbidden {
		t.Errorf("domain admin foreign-domain altname = %d, want 403", s)
	}
	wantEq(t, strings.Join(d.setAltnames, ","), "ali", "the altnames after the refused foreign altname")
}

// TestSystemAdminAliasValueUnrestricted is the positive control: a full system
// admin is never refused by the value-scope gate, so the gate contains domain
// admins without constraining the trusted system role.
func TestSystemAdminAliasValueUnrestricted(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 1,
		roles:   []directory.AdminRole{{Role: directory.AdminSystem}},
		domains: []directory.DomainInfo{{ID: 1, Name: "acme.test"}},
		knownUsers: map[string]directory.UserDetail{
			"in@acme.test": {Username: "in@acme.test", ID: 10, DomainID: 1},
		},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	if s := statusOf(authedReq(t, ts, "PUT", "/admin/users/in@acme.test/aliases", session, csrf,
		`{"aliases":["anything@elsewhere.test"]}`)); s == http.StatusForbidden {
		t.Errorf("system admin alias refused by value-scope gate (403)")
	}
}

// TestDomainAdminCannotGrantRoles is the privilege-escalation boundary: a domain
// admin, even over all domains, cannot create roles or grant any tier to a
// user, so it can never escalate itself to system authority. Role administration
// stays full-system-admin-only.
func TestDomainAdminCannotGrantRoles(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 7,
		perms:      []directory.Permission{{Name: directory.PermDomainAdmin, Params: "*"}},
		knownUsers: map[string]directory.UserDetail{"u@acme.test": {Username: "u@acme.test", ID: 10, DomainID: 1}},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	if s := statusOf(authedReq(t, ts, "POST", "/admin/roles", session, csrf, `{"name":"X"}`)); s != http.StatusForbidden {
		t.Errorf("domain admin create named role = %d, want 403", s)
	}
	if s := statusOf(authedReq(t, ts, "POST", "/admin/users/u@acme.test/roles", session, csrf, `{"role":"system"}`)); s != http.StatusForbidden {
		t.Errorf("domain admin grant tier = %d, want 403 (escalation boundary)", s)
	}
	if s := statusOf(authedGET(t, ts, "/admin/users/u@acme.test/roles", session)); s != http.StatusForbidden {
		t.Errorf("domain admin list user roles = %d, want 403", s)
	}
	if len(d.namedRoles) != 0 || d.grantedRole != "" {
		t.Errorf("a refused caller wrote roles: named %v, granted %q", d.namedRoles, d.grantedRole)
	}
}

// TestDomainPurgeCapability proves the destructive domain-purge endpoint honors
// the DomainPurge capability: a full system admin and a DomainPurge holder may
// purge (and the deleteFiles query flag reaches the store), while a read-only
// admin or a domain admin without the capability may not.
func TestDomainPurgeCapability(t *testing.T) {
	sys := systemAdminDir()
	ts := adminServer(t, sys)
	session, csrf := loginCookies(t, ts)
	if s := statusOf(authedReq(t, ts, "DELETE", "/admin/domains/5?deleteFiles=true", session, csrf, "")); s != http.StatusNoContent {
		t.Errorf("system admin purge = %d, want 204", s)
	}
	if sys.purgedDomain != 5 || !sys.purgeFiles {
		t.Errorf("purge invoked with id=%d files=%v, want 5/true", sys.purgedDomain, sys.purgeFiles)
	}

	purger := &fakeDir{authOK: true, uid: 2, perms: []directory.Permission{{Name: directory.PermDomainPurge}}}
	tsP := adminServer(t, purger)
	sP, cP := loginCookies(t, tsP)
	if s := statusOf(authedReq(t, tsP, "DELETE", "/admin/domains/9", sP, cP, "")); s != http.StatusNoContent {
		t.Errorf("DomainPurge holder purge = %d, want 204", s)
	}
	if purger.purgeFiles {
		t.Errorf("deleteFiles defaulted true without the query flag")
	}

	denied := []struct {
		name string
		dir  *fakeDir
	}{
		{"read-only admin", &fakeDir{authOK: true, uid: 3, perms: []directory.Permission{{Name: directory.PermSystemAdminRO}}}},
		{"domain admin without purge", &fakeDir{authOK: true, uid: 4, perms: []directory.Permission{{Name: directory.PermDomainAdmin, Params: "*"}}}},
	}
	for _, c := range denied {
		tsx := adminServer(t, c.dir)
		sx, cx := loginCookies(t, tsx)
		if s := statusOf(authedReq(t, tsx, "DELETE", "/admin/domains/9", sx, cx, "")); s != http.StatusForbidden {
			t.Errorf("%s purge = %d, want 403", c.name, s)
		}
		if c.dir.purgedDomain != 0 {
			t.Errorf("%s purged domain %d", c.name, c.dir.purgedDomain)
		}
	}

	missing := systemAdminDir()
	missing.purgeDomainMissing = true
	tsM := adminServer(t, missing)
	sM, cM := loginCookies(t, tsM)
	if s := statusOf(authedReq(t, tsM, "DELETE", "/admin/domains/999", sM, cM, "")); s != http.StatusNotFound {
		t.Errorf("purge unknown domain = %d, want 404", s)
	}
}

// TestReadOnlyAdminReadWriteSplit is the two-direction enforcement guarantee for
// a read-only system administrator: every read is admitted (never 403) and every
// state-changing request is refused (403). It pins the method-aware chokepoint,
// the single place that makes SystemAdminRO read-everything-write-nothing, and
// the two routes that deviate from it (the org LDAP scope and the password
// endpoint).
func TestReadOnlyAdminReadWriteSplit(t *testing.T) {
	d := &fakeDir{
		authOK:    true,
		uid:       1,
		perms:     []directory.Permission{{Name: directory.PermSystemAdminRO}},
		orgs:      map[int64]directory.OrgInfo{1: {ID: 1, Name: "Acme"}},
		ldapConns: map[int64]directory.LDAPConnection{1: {ID: 1, Name: "hq", URI: "ldaps://x"}},
		ldapBindings: map[int64]directory.LDAPBinding{
			1: {ID: 1, ConnectionID: 1, DomainID: 1, Domain: "hermex.test"}},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	// A read-only admin signs in (holds authority), login itself must succeed.
	if session == "" {
		t.Fatal("read-only admin could not sign in")
	}

	// Reads: never blocked by authorization. The org-LDAP GET is the deviation
	// that a naive write-only scope check would wrongly refuse.
	reads := []string{
		"/admin/users",
		"/admin/domains",
		"/admin/aliases",
		"/admin/orgs",
		"/admin/orgs/1",
		"/admin/syncpolicy",
		"/admin/users/u@hermex.test/roles",
		"/admin/ldap/connections",
		"/admin/ldap/bindings",
		"/admin/ldap/bindings/1",
	}
	for _, path := range reads {
		resp := authedGET(t, ts, path, session)
		closeBody(t, resp.Body)
		if resp.StatusCode == http.StatusForbidden {
			t.Errorf("read %s: read-only admin got 403, want admitted", path)
		}
	}
	// Genuine admission (not merely a different error) on the unparameterized lists.
	for _, path := range []string{"/admin/users", "/admin/domains", "/admin/orgs", "/admin/syncpolicy"} {
		resp := authedGET(t, ts, path, session)
		wantStatus(t, resp, http.StatusOK, "read "+path)
	}

	// Mutations: refused on every state change.
	muts := []struct{ method, path, body string }{
		{"POST", "/admin/users", `{"email":"x@hermex.test","password":"p"}`},
		{"PUT", "/admin/users/u@hermex.test", `{}`},
		{"DELETE", "/admin/users/u@hermex.test", `{}`},
		{"POST", "/admin/domains", `{"name":"x.test"}`},
		{"POST", "/admin/aliases", `{"alias":"a@hermex.test","main":"u@hermex.test"}`},
		{"POST", "/admin/orgs", `{"name":"X"}`},
		{"PUT", "/admin/orgs/1", `{"name":"Y"}`},
		{"DELETE", "/admin/orgs/1", ``},
		{"PUT", "/admin/orgs/1/domains/2", ``},
		{"PUT", "/admin/syncpolicy", `{}`},
		{"POST", "/admin/ldap/connections", `{"Name":"x","URI":"ldaps://y"}`},
		{"PUT", "/admin/ldap/connections/1", `{"Name":"x","URI":"ldaps://y"}`},
		{"PUT", "/admin/ldap/bindings/1", `{}`},
		{"POST", "/admin/ldap/bindings/1/sync", ``},
		{"POST", "/admin/users/u@hermex.test/roles", `{"role":"system"}`},
		{"DELETE", "/admin/users/u@hermex.test/roles", `{"role":"system"}`},
		{"POST", "/admin/users/u@hermex.test/password", `{"password":"newpw"}`},
	}
	for _, m := range muts {
		resp := authedReq(t, ts, m.method, m.path, session, csrf, m.body)
		wantStatus(t, resp, http.StatusForbidden, "mutation "+m.method+" "+m.path)
	}
	if d.createdAlias != "" {
		t.Errorf("a read-only admin created alias %q", d.createdAlias)
	}
}

// TestFullAdminMayMutate is the positive control for the read/write split: a full
// system admin is not refused on a representative mutation, proving the gate
// admits writes rather than blocking everyone.
func TestFullAdminMayMutate(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 1, roles: []directory.AdminRole{{Role: directory.AdminSystem}}}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	resp := authedReq(t, ts, "POST", "/admin/domains", session, csrf, `{"name":"x.test"}`)
	closeBody(t, resp.Body)
	if resp.StatusCode == http.StatusForbidden {
		t.Errorf("full system admin refused a mutation (403)")
	}
}

// TestResetPasswdCapabilityIsAdditive proves the password endpoint honors the
// ResetPasswd capability without it being a write bypass: a ResetPasswd holder
// may reset a password, a read-only admin without it may not, and the holder is
// still refused other mutations.
func TestResetPasswdCapabilityIsAdditive(t *testing.T) {
	// Read-only admin WITHOUT ResetPasswd: refused at the password endpoint.
	roOnly := &fakeDir{authOK: true, uid: 5, perms: []directory.Permission{{Name: directory.PermSystemAdminRO}}}
	ts := adminServer(t, roOnly)
	session, csrf := loginCookies(t, ts)
	resp := authedReq(t, ts, "POST", "/admin/users/u@hermex.test/password", session, csrf, `{"password":"newpw"}`)
	wantStatus(t, resp, http.StatusForbidden, "password reset without perm")

	// ResetPasswd holder: admitted at the password endpoint (204), refused elsewhere.
	helpdesk := &fakeDir{authOK: true, uid: 5, perms: []directory.Permission{{Name: directory.PermResetPasswd}}}
	ts2 := adminServer(t, helpdesk)
	session2, csrf2 := loginCookies(t, ts2)
	pwResp := authedReq(t, ts2, "POST", "/admin/users/u@hermex.test/password", session2, csrf2, `{"password":"newpw"}`)
	wantStatus(t, pwResp, http.StatusNoContent, "password reset with perm")
	otherResp := authedReq(t, ts2, "POST", "/admin/domains", session2, csrf2, `{"name":"x.test"}`)
	wantStatus(t, otherResp, http.StatusForbidden, "unrelated mutation")
}
