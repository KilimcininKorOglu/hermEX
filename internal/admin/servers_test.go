package admin

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func TestAdminServersAuthorizationAndValidation(t *testing.T) {
	roDir := &fakeDir{
		authOK:  true,
		uid:     7,
		perms:   []directory.Permission{{Name: directory.PermSystemAdminRO}},
		servers: []directory.Server{{ID: 0, Name: "primary", Enabled: true}},
	}
	tsRO := adminServer(t, roDir)
	sessRO, csrfRO := loginCookies(t, tsRO)
	wantStatus(t, authedGET(t, tsRO, "/admin/servers", sessRO), http.StatusOK, "RO can list servers")
	wantStatus(t, authedPOST(t, tsRO, "/admin/servers", sessRO, csrfRO, `{"id":1,"name":"pod1"}`), http.StatusForbidden, "RO cannot create server")
	wantStatus(t, authedReq(t, tsRO, "DELETE", "/admin/servers/1", sessRO, csrfRO, ""), http.StatusForbidden, "RO cannot delete server")

	domDir := &fakeDir{
		authOK: true,
		uid:    8,
		roles:  []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}},
	}
	tsDom := adminServer(t, domDir)
	sessDom, _ := loginCookies(t, tsDom)
	wantStatus(t, authedGET(t, tsDom, "/admin/servers", sessDom), http.StatusForbidden, "domain admin cannot list servers")
}

func TestAdminServersCRUDConflictAndDomainUpdateHomeserver(t *testing.T) {
	d := &fakeDir{
		authOK:       true,
		uid:          7,
		roles:        []directory.AdminRole{{Role: directory.AdminSystem}},
		domainDetail: directory.DomainDetail{ID: 1, Name: "acme.test", Homeserver: 2},
		servers:      []directory.Server{{ID: 0, Name: "primary", Enabled: true, IsDefault: true, Weight: 100}},
	}
	ts := adminServer(t, d)
	sess, csrf := loginCookies(t, ts)

	wantStatus(t, authedPOST(t, ts, "/admin/servers", sess, csrf, `{"id":256,"name":"bad"}`), http.StatusBadRequest, "reject out-of-range id")
	wantStatus(t, authedPOST(t, ts, "/admin/servers", sess, csrf, `{"id":2,"name":"pod2","internal_http_url":"ftp://bad"}`), http.StatusBadRequest, "reject bad url")
	wantStatus(t, authedPOST(t, ts, "/admin/servers", sess, csrf, `{"id":2,"name":"pod2","internal_http_url":"https://pod2.internal:8080"}`), http.StatusCreated, "create pod 2")
	wantStatus(t, authedPOST(t, ts, "/admin/servers", sess, csrf, `{"id":2,"name":"dup"}`), http.StatusConflict, "duplicate id refused")
	wantStatus(t, authedReq(t, ts, "PUT", "/admin/servers/2", sess, csrf, `{"notes":"eu-west","weight":150}`), http.StatusNoContent, "update pod 2")

	wantStatus(t, authedReq(t, ts, "DELETE", "/admin/servers/2", sess, csrf, ""), http.StatusConflict, "referenced server delete refused")
	wantStatus(t, authedReq(t, ts, "PUT", "/admin/domains/1", sess, csrf, `{"homeserver":0}`), http.StatusNoContent, "move domain to node 0")
	if d.updateDomainArg.Homeserver != 0 {
		t.Fatalf("updateDomainArg.Homeserver = %d, want 0", d.updateDomainArg.Homeserver)
	}
	d.domainDetail.Homeserver = 0
	wantStatus(t, authedReq(t, ts, "DELETE", "/admin/servers/2", sess, csrf, ""), http.StatusNoContent, "delete unreferenced pod 2")
}

func TestAdminServersUIAndDomainFormPermissions(t *testing.T) {
	d := &fakeDir{
		authOK:       true,
		uid:          7,
		roles:        []directory.AdminRole{{Role: directory.AdminSystem}},
		domainDetail: directory.DomainDetail{ID: 1, Name: "acme.test", Homeserver: 3},
		servers:      []directory.Server{{ID: 0, Name: "primary", Enabled: true}},
	}
	ts := adminServer(t, d)
	sess, csrf := loginCookies(t, ts)

	resp := authedGET(t, ts, "/admin/ui/servers", sess)
	body := wantBody(t, resp, http.StatusOK, "render servers UI")
	if !strings.Contains(body, "primary") {
		t.Fatalf("servers page missing primary node: %s", body)
	}

	form := url.Values{"id": {"4"}, "name": {"pod4"}, "weight": {"120"}, "enabled": {"1"}}
	uiResp := htmxPOST(t, ts, "/admin/ui/servers", sess, csrf, form)
	uiBody := wantBody(t, uiResp, http.StatusOK, "create server via UI")
	if !strings.Contains(uiBody, "pod4") {
		t.Fatalf("updated panel missing pod4: %s", uiBody)
	}

	domDir := &fakeDir{
		authOK:       true,
		uid:          9,
		roles:        []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}},
		domainDetail: directory.DomainDetail{ID: 1, Name: "acme.test", Homeserver: 3},
	}
	tsDom := adminServer(t, domDir)
	sessDom, csrfDom := loginCookies(t, tsDom)
	forgedForm := url.Values{"status": {"0"}, "homeserver": {"0"}}
	domResp := htmxPUT(t, tsDom, "/admin/ui/domains/1", sessDom, csrfDom, forgedForm)
	wantStatus(t, domResp, http.StatusOK, "domain admin domain form submit")
	if domDir.updateDomainArg.Homeserver != 3 {
		t.Fatalf("forged homeserver changed by domain admin: got %d, want 3", domDir.updateDomainArg.Homeserver)
	}
}
