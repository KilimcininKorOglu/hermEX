package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"hermex/internal/directory"
)

// systemAdminDir builds a fake directory whose caller is a full system admin.
func systemAdminDir() *fakeDir {
	return &fakeDir{authOK: true, uid: 1, roles: []directory.AdminRole{{Role: directory.AdminSystem}}}
}

// TestAdminNamedRolesCRUD drives the named-role JSON API end-to-end: create
// returns 201 and an id, get and list reflect the role with its permissions,
// update replaces them, and delete removes it (get afterwards is 404).
func TestAdminNamedRolesCRUD(t *testing.T) {
	ts := adminServer(t, systemAdminDir())
	session, csrf := loginCookies(t, ts)

	body := `{"name":"Helpdesk","description":"Reset passwords",` +
		`"permissions":[{"name":"ResetPasswd","params":""},{"name":"DomainAdmin","params":"*"}],` +
		`"userIDs":[5,7]}`
	resp := authedPOST(t, ts, "/admin/roles", session, csrf, body)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create status %d, want 201", resp.StatusCode)
	}
	var created struct{ ID int64 }
	mustNoErr(t, json.NewDecoder(resp.Body).Decode(&created), "decode the created role")
	closeBody(t, resp.Body)
	if created.ID == 0 {
		t.Fatal("create returned id 0")
	}
	path := "/admin/roles/" + itoa(created.ID)

	got := wantBody(t, authedGET(t, ts, path, session), http.StatusOK, "get role")
	for _, want := range []string{"Helpdesk", "ResetPasswd", "DomainAdmin"} {
		wantContains(t, got, want, "the read carries what was created")
	}

	list := wantBody(t, authedGET(t, ts, "/admin/roles", session), http.StatusOK, "list roles")
	wantContains(t, list, "Helpdesk", "the listing carries the created role")

	upd := authedPUT(t, ts, path, session, csrf,
		`{"name":"Helpdesk RO","description":"","permissions":[{"name":"SystemAdminRO","params":""}],"userIDs":[]}`)
	wantStatus(t, upd, http.StatusNoContent, "update role")
	updated := wantBody(t, authedGET(t, ts, path, session), http.StatusOK, "get after update")
	wantContains(t, updated, "Helpdesk RO", "the update replaced the name")
	wantContains(t, updated, "SystemAdminRO", "the update replaced the permissions")

	wantStatus(t, authedDELETE(t, ts, path, session, csrf, ""), http.StatusNoContent, "delete role")
	wantStatus(t, authedGET(t, ts, path, session), http.StatusNotFound, "get after delete")
}

// TestAdminRolePermissionsCatalog proves the editor catalog lists every
// permission type with its scope kind.
func TestAdminRolePermissionsCatalog(t *testing.T) {
	ts := adminServer(t, systemAdminDir())
	session, _ := loginCookies(t, ts)
	body := wantBody(t, authedGET(t, ts, "/admin/roles/permissions", session), http.StatusOK, "permissions catalog")
	for _, want := range []string{
		"SystemAdmin", "SystemAdminRO", "OrgAdmin", "DomainAdmin",
		"DomainAdminRO", "DomainPurge", "ResetPasswd",
		"DiscoveryManagement", "ComplianceAdmin", "AuditReader",
		"QueueOperator", "QuarantineOperator", "BackupOperator",
		"ApplicationImpersonation", `"org"`, `"domain"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("permissions catalog missing %q: %s", want, body)
		}
	}
}

// TestAdminRoleCreateMapsError proves a directory rejection (e.g. a bad name or
// permission, which the directory layer validates) surfaces as a 400. The
// validation itself is covered at the directory layer; here the fake injects the
// error to pin the handler's mapping.
func TestAdminRoleCreateMapsError(t *testing.T) {
	d := systemAdminDir()
	d.createErr = errors.New("role name must be 1..64 characters")
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	wantStatus(t, authedPOST(t, ts, "/admin/roles", session, csrf, `{"name":""}`),
		http.StatusBadRequest, "create with directory error")
}

// TestAdminRoleChangeNeedsASystemAdmin proves a domain admin cannot rewrite or
// delete a named role. Rewriting one to SystemAdmin with the caller as a member
// would hand the caller every domain.
func TestAdminRoleChangeNeedsASystemAdmin(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 7, perms: []directory.Permission{{Name: directory.PermDomainAdmin, Params: "1"}},
		namedRoles: map[int64]directory.RoleDetail{1: roleDetail(1, "Helpdesk", "", nil, nil)}}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	unauthResp, err := http.Get(ts.URL + "/admin/roles")
	mustNoErr(t, err, "unauthenticated roles request")
	wantStatus(t, unauthResp, http.StatusUnauthorized, "unauthenticated roles")

	wantStatus(t, authedPUT(t, ts, "/admin/roles/1", session, csrf,
		`{"name":"Helpdesk","permissions":[{"name":"SystemAdmin","params":""}],"userIDs":[7]}`),
		http.StatusForbidden, "domain-admin role update")
	wantStatus(t, authedDELETE(t, ts, "/admin/roles/1", session, csrf, ""), http.StatusForbidden, "domain-admin role delete")
	got, ok := d.namedRoles[1]
	if !ok || len(got.Permissions) != 0 || len(got.UserIDs) != 0 {
		t.Errorf("a domain admin changed role 1: present %v, %+v", ok, got)
	}
}

// TestAdminRoleNotFound proves get/update/delete on an unknown id are 404.
func TestAdminRoleNotFound(t *testing.T) {
	ts := adminServer(t, systemAdminDir())
	session, csrf := loginCookies(t, ts)
	cases := []struct {
		name string
		do   func() *http.Response
	}{
		{"get", func() *http.Response { return authedGET(t, ts, "/admin/roles/999", session) }},
		{"update", func() *http.Response { return authedPUT(t, ts, "/admin/roles/999", session, csrf, `{"name":"X"}`) }},
		{"delete", func() *http.Response { return authedDELETE(t, ts, "/admin/roles/999", session, csrf, "") }},
	}
	for _, c := range cases {
		wantStatus(t, c.do(), http.StatusNotFound, c.name+" unknown role")
	}
}
