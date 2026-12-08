package admin

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"hermex/internal/directory"
)

// TestUIRolesPage proves the roles list page renders for an admin.
func TestUIRolesPage(t *testing.T) {
	d := systemAdminDir()
	d.namedRoles = map[int64]directory.RoleDetail{
		1: roleDetail(1, "Helpdesk", "Reset passwords", []directory.Permission{{Name: directory.PermResetPasswd}}, []int64{5}),
	}
	ts := adminServer(t, d)
	session, _ := loginCookies(t, ts)

	req := newRequest(t, "GET", ts.URL+"/admin/ui/roles", nil)
	unauthResp, err := noRedirectClient().Do(req)
	mustNoErr(t, err, "unauth roles request")
	wantStatus(t, unauthResp, http.StatusSeeOther, "unauthenticated roles GET")

	resp := authedGET(t, ts, "/admin/ui/roles", session)
	body := wantBody(t, resp, http.StatusOK, "roles page")
	if !strings.Contains(body, "Helpdesk") {
		t.Errorf("roles page missing the role: %s", body)
	}
}

// TestUIRoleCreate proves the list-page form creates a role and refreshes the panel.
func TestUIRoleCreate(t *testing.T) {
	d := systemAdminDir()
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	resp := htmxPOST(t, ts, "/admin/ui/roles", session, csrf, url.Values{"name": {"Helpdesk"}, "description": {"d"}})
	body := wantBody(t, resp, http.StatusOK, "create role")
	if len(d.namedRoles) != 1 {
		t.Fatalf("role not stored: %v", d.namedRoles)
	}
	if !strings.Contains(body, "Helpdesk") {
		t.Errorf("refreshed panel missing the new role: %s", body)
	}
}

// TestUIRoleDetailEditor proves the editor renders the current permission set
// with the assigned permissions pre-checked.
func TestUIRoleDetailEditor(t *testing.T) {
	d := systemAdminDir()
	d.users = []directory.UserInfo{{ID: 5, Username: "u@hermex.test"}}
	d.namedRoles = map[int64]directory.RoleDetail{
		1: roleDetail(1, "Helpdesk", "", []directory.Permission{
			{Name: directory.PermResetPasswd},
			{Name: directory.PermOrgAdmin, Params: "*"},
		}, []int64{5}),
	}
	ts := adminServer(t, d)
	session, _ := loginCookies(t, ts)
	resp := authedGET(t, ts, "/admin/ui/roles/1", session)
	body := wantBody(t, resp, http.StatusOK, "role detail")
	if !strings.Contains(body, `value="ResetPasswd" checked`) {
		t.Errorf("ResetPasswd capability not pre-checked: %s", body)
	}
	if !strings.Contains(body, `name="orgadmin" value="*" checked`) {
		t.Errorf("OrgAdmin(all) not pre-checked: %s", body)
	}
	if !strings.Contains(body, `name="user" value="5" checked`) {
		t.Errorf("assigned user not pre-selected: %s", body)
	}
}

// TestUIRoleSave proves the editor form rebuilds the permission set and user
// assignments and replaces the role.
func TestUIRoleSave(t *testing.T) {
	d := systemAdminDir()
	d.users = []directory.UserInfo{{ID: 5, Username: "u@hermex.test"}}
	d.namedRoles = map[int64]directory.RoleDetail{
		1: roleDetail(1, "Helpdesk", "", nil, nil),
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	form := url.Values{
		"name":          {"Helpdesk"},
		"description":   {"reset only"},
		"cap":           {directory.PermResetPasswd},
		"orgadmin":      {"*"},
		"impersonation": {"3"},
		"user":          {"5"},
	}
	resp := htmxPUT(t, ts, "/admin/ui/roles/1", session, csrf, form)
	body := wantBody(t, resp, http.StatusOK, "role save")
	if !strings.Contains(body, "Saved") {
		t.Errorf("save did not confirm: %s", body)
	}
	got := d.namedRoles[1]
	if !hasPerm(got.Permissions, directory.PermResetPasswd, "") ||
		!hasPerm(got.Permissions, directory.PermOrgAdmin, "*") ||
		!hasPerm(got.Permissions, directory.PermImpersonation, "3") {
		t.Errorf("saved permissions = %+v", got.Permissions)
	}
	if len(got.UserIDs) != 1 || got.UserIDs[0] != 5 {
		t.Errorf("saved users = %+v, want [5]", got.UserIDs)
	}
}

// TestUIRoleSaveHidesTheEditorWhenTheRoleCannotBeReread proves the editor a save
// re-renders is hidden when the saved role cannot be read back. It rendered an
// empty role with nothing checked, and saving that stripped every grant.
func TestUIRoleSaveHidesTheEditorWhenTheRoleCannotBeReread(t *testing.T) {
	d := systemAdminDir()
	d.namedRoles = map[int64]directory.RoleDetail{1: roleDetail(1, "Helpdesk", "", nil, nil)}
	d.readErrs = map[string]error{"GetRole": errReadFailed}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	body := wantBody(t, htmxPUT(t, ts, "/admin/ui/roles/1", session, csrf, url.Values{"name": {"Helpdesk"}}), http.StatusOK, "save")
	wantContains(t, body, "Could not read the role", "the failed read is reported")
	if strings.Contains(body, `hx-put="/admin/ui/roles/1"`) {
		t.Errorf("the editor is offered after the role could not be read:\n%s", body)
	}
}

// TestUIRoleDelete proves the delete action removes the role and redirects.
func TestUIRoleDelete(t *testing.T) {
	d := systemAdminDir()
	d.namedRoles = map[int64]directory.RoleDetail{1: roleDetail(1, "Helpdesk", "", nil, nil)}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	resp := htmxPOST(t, ts, "/admin/ui/roles/1/delete", session, csrf, url.Values{})
	wantStatus(t, resp, http.StatusOK, "delete role")
	if resp.Header.Get("HX-Redirect") != "/admin/ui/roles" {
		t.Errorf("delete redirect = %q, want /admin/ui/roles", resp.Header.Get("HX-Redirect"))
	}
	if len(d.namedRoles) != 0 {
		t.Errorf("role not deleted: %v", d.namedRoles)
	}
}

// TestUIRolesReadOnlyViewButNotEdit proves a read-only admin may view the roles
// UI but cannot change it: the page renders, the save is refused.
func TestUIRolesReadOnlyViewButNotEdit(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 1, perms: []directory.Permission{{Name: directory.PermSystemAdminRO}}}
	d.namedRoles = map[int64]directory.RoleDetail{1: roleDetail(1, "Helpdesk", "", nil, nil)}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	page := authedGET(t, ts, "/admin/ui/roles", session)
	wantStatus(t, page, http.StatusOK, "read-only roles page")

	save := htmxPUT(t, ts, "/admin/ui/roles/1", session, csrf, url.Values{"name": {"X"}})
	wantStatus(t, save, http.StatusForbidden, "read-only role save")

	// Creating a role and deleting one are writes too: a read-only admin who could
	// create a role holding SystemAdmin and assign it would lift its own rights.
	wantStatus(t, htmxPOST(t, ts, "/admin/ui/roles", session, csrf, url.Values{"name": {"Escalate"}}),
		http.StatusForbidden, "read-only admin: role create")
	wantStatus(t, htmxPOST(t, ts, "/admin/ui/roles/1/delete", session, csrf, url.Values{}),
		http.StatusForbidden, "read-only admin: role delete")
	if len(d.namedRoles) != 1 || d.namedRoles[1].Name != "Helpdesk" {
		t.Errorf("a read-only admin changed the roles: %+v", d.namedRoles)
	}
}

// TestUIFineGrainedCapabilitiesRenderAndSave proves all six fine-grained
// capabilities render in the role editor and round-trip cleanly on save.
func TestUIFineGrainedCapabilitiesRenderAndSave(t *testing.T) {
	caps := []string{
		directory.PermDiscoveryManagement,
		directory.PermComplianceAdmin,
		directory.PermAuditReader,
		directory.PermQueueOperator,
		directory.PermQuarantineOperator,
		directory.PermBackupOperator,
	}
	d := systemAdminDir()
	d.namedRoles = map[int64]directory.RoleDetail{
		1: roleDetail(1, "FineGrained", "", []directory.Permission{{Name: directory.PermAuditReader}}, nil),
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	body := wantBody(t, authedGET(t, ts, "/admin/ui/roles/1", session), http.StatusOK, "fine-grained role editor")
	for _, capName := range caps {
		wantContains(t, body, `value="`+capName+`"`, "role editor checkbox "+capName)
	}
	wantContains(t, body, `value="AuditReader" checked`, "AuditReader pre-checked")

	form := url.Values{"name": {"FineGrained"}, "cap": caps}
	saveBody := wantBody(t, htmxPUT(t, ts, "/admin/ui/roles/1", session, csrf, form), http.StatusOK, "fine-grained role save")
	wantContains(t, saveBody, "Saved", "save confirmation")
	got := d.namedRoles[1]
	for _, capName := range caps {
		if !hasPerm(got.Permissions, capName, "") {
			t.Errorf("missing saved capability %q in %+v", capName, got.Permissions)
		}
	}
}
