package admin

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
)

func oauthAPIDir(roles ...directory.AdminRole) *fakeDir {
	return &fakeDir{
		authOK: true, uid: 7, roles: roles,
		domains: []directory.DomainInfo{
			{ID: 1, Name: "a.test"},
			{ID: 2, Name: "b.test"},
			{ID: 3, Name: "c.test"},
		},
		knownUsers: map[string]directory.UserDetail{
			"alice@a.test": {ID: 11, Username: "alice@a.test", DomainID: 1},
			"bob@b.test":   {ID: 12, Username: "bob@b.test", DomainID: 2},
		},
		oauthProviders: map[int64]directory.OAuthProvider{
			1: {ID: 1, Name: "Builtin", ProviderType: "builtin", Issuer: "https://mail.a.test", ClientSecret: "prov-secret-123", Enabled: true},
		},
		oauthBindings: map[int64]directory.OAuthDomainBinding{
			1: {ID: 1, DomainID: 1, Domain: "a.test", ProviderID: 1, ProviderName: "Builtin", UseBuiltin: true, Enabled: true},
			2: {ID: 2, DomainID: 2, Domain: "b.test", ProviderID: 1, ProviderName: "Builtin", UseBuiltin: true, Enabled: true},
		},
		oauthClients: map[int64]directory.OAuthClient{
			1: {ID: 1, ClientID: "app-1", Name: "Mail App", ClientSecret: "cli-secret-456", RedirectURIs: "http://localhost", IsPublic: false, Enabled: true},
		},
		oauthGrants: []directory.OAuthGrant{
			{ID: 1, UserID: 11, UserEmail: "alice@a.test", ClientID: "app-1", ClientName: "Mail App", Scopes: "openid email imap", ExpiresAt: time.Now().Add(time.Hour).Unix()},
			{ID: 2, UserID: 12, UserEmail: "bob@b.test", ClientID: "app-1", ClientName: "Mail App", Scopes: "openid email imap", ExpiresAt: time.Now().Add(time.Hour).Unix()},
		},
	}
}

func TestOAuthProvidersAndClientsRBACAndSecretMasking(t *testing.T) {
	dDom := oauthAPIDir(directory.AdminRole{Role: directory.AdminDomain, ScopeID: 1})
	tsDom := adminServer(t, dDom)
	sessDom, csrfDom := loginCookies(t, tsDom)
	wantStatus(t, authedGET(t, tsDom, "/admin/oauth/providers", "bad-cookie"), http.StatusUnauthorized, "unauth providers")
	wantStatus(t, authedGET(t, tsDom, "/admin/oauth/providers", sessDom), http.StatusForbidden, "domain admin provider list")
	wantStatus(t, authedPOST(t, tsDom, "/admin/oauth/clients", sessDom, csrfDom, `{"client_id":"x","name":"x"}`), http.StatusForbidden, "domain admin client create")

	dRO := oauthAPIDir()
	dRO.perms = []directory.Permission{{Name: directory.PermSystemAdminRO}}
	tsRO := adminServer(t, dRO)
	sessRO, csrfRO := loginCookies(t, tsRO)
	provBody := wantBody(t, authedGET(t, tsRO, "/admin/oauth/providers", sessRO), http.StatusOK, "ro provider list")
	wantNotContains(t, provBody, "prov-secret-123", "provider list leaks secret")
	wantContains(t, provBody, `"client_secret_set":true`, "provider secret flag")
	cliBody := wantBody(t, authedGET(t, tsRO, "/admin/oauth/clients", sessRO), http.StatusOK, "ro client list")
	wantNotContains(t, cliBody, "cli-secret-456", "client list leaks secret")
	wantStatus(t, authedPOST(t, tsRO, "/admin/oauth/providers", sessRO, csrfRO, `{"name":"p2","issuer":"https://idp.test"}`), http.StatusForbidden, "ro create provider")

	dSys := oauthAPIDir(directory.AdminRole{Role: directory.AdminSystem})
	tsSys := adminServer(t, dSys)
	sessSys, csrfSys := loginCookies(t, tsSys)
	wantStatus(t, authedPOST(t, tsSys, "/admin/oauth/providers", sessSys, csrfSys, `{"name":"bad-url","issuer":"http://evil.example"}`), http.StatusBadRequest, "non-https issuer rejected")
	wantStatus(t, authedPUT(t, tsSys, "/admin/oauth/providers/1", sessSys, csrfSys, `{"name":"Builtin Updated","issuer":"https://mail.a.test"}`), http.StatusNoContent, "update preserves secret")
	if dSys.oauthProviders[1].ClientSecret != "prov-secret-123" {
		t.Fatalf("empty client_secret wiped stored secret: %q", dSys.oauthProviders[1].ClientSecret)
	}
}

func TestOAuthBindingsDomainAndOrgScope(t *testing.T) {
	d := oauthAPIDir(directory.AdminRole{Role: directory.AdminDomain, ScopeID: 1})
	ts := adminServer(t, d)
	sess, csrf := loginCookies(t, ts)

	wantStatus(t, authedGET(t, ts, "/admin/oauth/bindings/1", sess), http.StatusOK, "own binding read")
	wantStatus(t, authedGET(t, ts, "/admin/oauth/bindings/2", sess), http.StatusForbidden, "other binding read")
	wantStatus(t, authedPUT(t, ts, "/admin/oauth/bindings/2", sess, csrf, `{"require_oauth":true}`), http.StatusForbidden, "other binding write")
	wantStatus(t, authedPOST(t, ts, "/admin/oauth/bindings", sess, csrf, `{"domain_id":2,"provider_id":1}`), http.StatusForbidden, "bind other domain refused")
	wantStatus(t, authedPUT(t, ts, "/admin/oauth/bindings/1", sess, csrf, `{"require_oauth":true}`), http.StatusNoContent, "own binding write")

	list := wantBody(t, authedGET(t, ts, "/admin/oauth/bindings", sess), http.StatusOK, "list bindings")
	wantContains(t, list, "a.test", "own binding visible")
	wantNotContains(t, list, "b.test", "other binding hidden")

	dOrg := oauthAPIDir(directory.AdminRole{Role: directory.AdminOrg, ScopeID: 5})
	dOrg.domainDetail = directory.DomainDetail{ID: 1, Name: "a.test", OrgID: 5}
	tsOrg := adminServer(t, dOrg)
	sessOrg, csrfOrg := loginCookies(t, tsOrg)
	wantStatus(t, authedPUT(t, tsOrg, "/admin/oauth/bindings/1", sessOrg, csrfOrg, `{"require_oauth":true}`), http.StatusNoContent, "org admin own org")
	dOrg.domainDetail.OrgID = 9
	wantStatus(t, authedPUT(t, tsOrg, "/admin/oauth/bindings/1", sessOrg, csrfOrg, `{"require_oauth":false}`), http.StatusForbidden, "org admin other org")
}

func TestOAuthGrantsScopeAndUIRendering(t *testing.T) {
	d := oauthAPIDir(directory.AdminRole{Role: directory.AdminDomain, ScopeID: 1})
	ts := adminServer(t, d)
	sess, csrf := loginCookies(t, ts)

	aliceGrants := wantBody(t, authedGET(t, ts, "/admin/oauth/grants/alice@a.test", sess), http.StatusOK, "own domain user grants")
	wantContains(t, aliceGrants, "Mail App", "alice grant listed")
	wantStatus(t, authedGET(t, ts, "/admin/oauth/grants/bob@b.test", sess), http.StatusForbidden, "other domain user grants")
	wantStatus(t, authedDELETE(t, ts, "/admin/oauth/grants/alice@a.test/1", sess, csrf, ""), http.StatusNoContent, "revoke own domain user grant")
	if !d.oauthGrants[0].Revoked {
		t.Fatal("grant 1 was not revoked")
	}

	dSys := oauthAPIDir(directory.AdminRole{Role: directory.AdminSystem})
	tsSys := adminServer(t, dSys)
	sessSys, _ := loginCookies(t, tsSys)
	uiHTML := wantBody(t, authedGET(t, tsSys, "/admin/ui/oauth", sessSys), http.StatusOK, "oauth UI page")
	if !strings.Contains(uiHTML, "/admin/ui/oauth/providers") || !strings.Contains(uiHTML, "/admin/ui/oauth/clients") {
		t.Fatalf("missing OAuth UI forms in /admin/ui/oauth")
	}
	wantStatus(t, authedPOST(t, tsSys, "/admin/ui/oauth/providers", sessSys, "", "name=x&issuer=https://x.test"), http.StatusForbidden, "missing CSRF on UI POST")
}
