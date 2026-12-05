package admin

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/easpolicy"
)

// TestAdminGetUserSyncPolicy proves a system admin reads a user's device-policy
// override as the partial field map.
func TestAdminGetUserSyncPolicy(t *testing.T) {
	store := &fakeStore{syncPolicy: map[string]easpolicy.Policy{
		"/mb/alice": {"DevicePasswordEnabled": 1, "MinDevicePasswordLength": 8},
	}}
	ts := adminServerStore(t, folderUserDir(), store)
	session, _ := loginCookies(t, ts)

	unauth := authedGET(t, ts, "/admin/users/alice@hermex.test/syncpolicy", "invalid-session")
	wantStatus(t, unauth, http.StatusUnauthorized, "unauthenticated syncpolicy GET")

	resp := authedGET(t, ts, "/admin/users/alice@hermex.test/syncpolicy", session)
	var got easpolicy.Policy
	err := json.NewDecoder(resp.Body).Decode(&got)
	closeBody(t, resp.Body)
	mustNoErr(t, err, "decode sync policy")
	if got["DevicePasswordEnabled"] != 1 || got["MinDevicePasswordLength"] != 8 {
		t.Errorf("sync policy = %v, want the override", got)
	}
}

// TestAdminSetUserSyncPolicy proves a system admin writes the override and that an
// unknown field is refused rather than stored.
func TestAdminSetUserSyncPolicy(t *testing.T) {
	store := &fakeStore{}
	ts := adminServerStore(t, folderUserDir(), store)
	session, csrf := loginCookies(t, ts)

	resp := authedPUT(t, ts, "/admin/users/alice@hermex.test/syncpolicy", session, csrf,
		`{"DevicePasswordEnabled":1,"MaxInactivityTimeDeviceLock":900}`)
	wantStatus(t, resp, http.StatusNoContent, "set sync policy")
	if store.setSyncDir != "/mb/alice" || store.setSyncPolicy["DevicePasswordEnabled"] != 1 || store.setSyncPolicy["MaxInactivityTimeDeviceLock"] != 900 {
		t.Errorf("stored = %q/%v, want the policy at /mb/alice", store.setSyncDir, store.setSyncPolicy)
	}

	bad := authedPUT(t, ts, "/admin/users/alice@hermex.test/syncpolicy", session, csrf, `{"NotAField":1}`)
	wantStatus(t, bad, http.StatusBadRequest, "unknown-field status")
}

// TestAdminUserSyncPolicyRequiresSystem proves a domain admin cannot read or write it.
func TestAdminUserSyncPolicyRequiresSystem(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}}}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	get := authedGET(t, ts, "/admin/users/alice@hermex.test/syncpolicy", session)
	wantStatus(t, get, http.StatusForbidden, "domain-admin GET")
	put := authedPUT(t, ts, "/admin/users/alice@hermex.test/syncpolicy", session, csrf, `{"DevicePasswordEnabled":1}`)
	wantStatus(t, put, http.StatusForbidden, "domain-admin PUT")
}

// TestUIUserSyncPolicy proves the detail-form save reads the tri-state controls: a set
// field is stored, a blank field is omitted (inherits), and success is reported.
func TestUIUserSyncPolicy(t *testing.T) {
	store := &fakeStore{}
	ts := adminServerStore(t, folderUserDir(), store)
	session, csrf := loginCookies(t, ts)

	resp := htmxPUT(t, ts, "/admin/ui/users/alice@hermex.test/syncpolicy", session, csrf, url.Values{
		"DevicePasswordEnabled":   {"1"},
		"MinDevicePasswordLength": {"6"},
		"AllowCamera":             {""}, // inherit
	})
	body := wantBody(t, resp, http.StatusOK, "ui sync policy save")
	got := store.setSyncPolicy
	if got["DevicePasswordEnabled"] != 1 || got["MinDevicePasswordLength"] != 6 {
		t.Errorf("stored = %v, want the set fields", got)
	}
	if _, set := got["AllowCamera"]; set {
		t.Errorf("a blank field was stored: %v (should inherit)", got)
	}
	if !strings.Contains(body, "Saved") {
		t.Errorf("ui save did not report success:\n%s", body)
	}
}

// TestAdminGetDefaultSyncPolicy proves a system admin reads the server-wide default
// device policy.
func TestAdminGetDefaultSyncPolicy(t *testing.T) {
	d := folderUserDir()
	d.defaultSyncPolicy = easpolicy.Policy{"DevicePasswordEnabled": 1, "MaxInactivityTimeDeviceLock": 600}
	ts := adminServerStore(t, d, &fakeStore{})
	session, _ := loginCookies(t, ts)

	resp := authedGET(t, ts, "/admin/syncpolicy", session)
	var got easpolicy.Policy
	err := json.NewDecoder(resp.Body).Decode(&got)
	closeBody(t, resp.Body)
	mustNoErr(t, err, "decode default policy")
	if got["DevicePasswordEnabled"] != 1 || got["MaxInactivityTimeDeviceLock"] != 600 {
		t.Errorf("default policy = %v, want the configured baseline", got)
	}
}

// TestAdminSetDefaultSyncPolicy proves a system admin writes the default and an unknown
// field is refused.
func TestAdminSetDefaultSyncPolicy(t *testing.T) {
	d := folderUserDir()
	ts := adminServerStore(t, d, &fakeStore{})
	session, csrf := loginCookies(t, ts)

	resp := authedPUT(t, ts, "/admin/syncpolicy", session, csrf, `{"DevicePasswordEnabled":1,"MinDevicePasswordLength":6}`)
	wantStatus(t, resp, http.StatusNoContent, "set default policy")
	if d.defaultSyncPolicy["DevicePasswordEnabled"] != 1 || d.defaultSyncPolicy["MinDevicePasswordLength"] != 6 {
		t.Errorf("stored default = %v, want the policy", d.defaultSyncPolicy)
	}

	bad := authedPUT(t, ts, "/admin/syncpolicy", session, csrf, `{"Nope":1}`)
	wantStatus(t, bad, http.StatusBadRequest, "unknown-field status")
}

// TestAdminDefaultSyncPolicyRequiresSystem proves a domain admin cannot read or write
// the server-wide default.
func TestAdminDefaultSyncPolicyRequiresSystem(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}}}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	get := authedGET(t, ts, "/admin/syncpolicy", session)
	wantStatus(t, get, http.StatusForbidden, "domain-admin default policy get")
	put := authedPUT(t, ts, "/admin/syncpolicy", session, csrf, `{"DevicePasswordEnabled":1}`)
	wantStatus(t, put, http.StatusForbidden, "domain-admin default policy put")
	// The panel forms are refused too: the server default and a user override both
	// decide whether a device may sync with no password.
	wantStatus(t, htmxPUT(t, ts, "/admin/ui/syncpolicy", session, csrf, url.Values{"DevicePasswordEnabled": {"0"}}),
		http.StatusForbidden, "domain-admin UI default policy")
	wantStatus(t, htmxPUT(t, ts, "/admin/ui/users/alice@hermex.test/syncpolicy", session, csrf,
		url.Values{"DevicePasswordEnabled": {"0"}}), http.StatusForbidden, "domain-admin UI user policy")
	if d.defaultSyncPolicy != nil {
		t.Errorf("a domain admin stored a default policy: %v", d.defaultSyncPolicy)
	}
}

// TestUISyncPolicyPage proves the server-default editor page renders the fields with the
// configured baseline pre-filled.
func TestUISyncPolicyPage(t *testing.T) {
	d := folderUserDir()
	d.defaultSyncPolicy = easpolicy.Policy{"MinDevicePasswordLength": 6}
	ts := adminServerStore(t, d, &fakeStore{})
	session, _ := loginCookies(t, ts)

	body := wantBody(t, authedGET(t, ts, "/admin/ui/syncpolicy", session), http.StatusOK, "ui sync policy")
	for _, want := range []string{"device policy (server default)", `name="MinDevicePasswordLength"`, `value="6"`} {
		if !strings.Contains(body, want) {
			t.Errorf("server-default page missing %q", want)
		}
	}
}

// TestUISaveSyncPolicy proves the server-default editor save writes the policy and
// reports success.
func TestUISaveSyncPolicy(t *testing.T) {
	d := folderUserDir()
	ts := adminServerStore(t, d, &fakeStore{})
	session, csrf := loginCookies(t, ts)

	resp := htmxPUT(t, ts, "/admin/ui/syncpolicy", session, csrf, url.Values{
		"DevicePasswordEnabled":       {"1"},
		"MaxInactivityTimeDeviceLock": {"900"},
		"AllowBluetooth":              {""}, // unset
	})
	body := wantBody(t, resp, http.StatusOK, "save sync policy")
	if d.defaultSyncPolicy["DevicePasswordEnabled"] != 1 || d.defaultSyncPolicy["MaxInactivityTimeDeviceLock"] != 900 {
		t.Errorf("stored default = %v, want the set fields", d.defaultSyncPolicy)
	}
	if _, set := d.defaultSyncPolicy["AllowBluetooth"]; set {
		t.Errorf("an unset field was stored: %v", d.defaultSyncPolicy)
	}
	if !strings.Contains(body, "Saved") {
		t.Errorf("save did not report success:\n%s", body)
	}
}

// TestSyncPolicyFormNamesTheRefusedField proves the policy forms say which field holds
// a value the policy refuses. They answered "Invalid value." alone, which left the
// operator to find the field among forty.
func TestSyncPolicyFormNamesTheRefusedField(t *testing.T) {
	d, store := folderUserDir(), &fakeStore{}
	ts := adminServerStore(t, d, store)
	session, csrf := loginCookies(t, ts)
	for _, path := range []string{
		"/admin/ui/syncpolicy",
		"/admin/ui/domains/1/syncpolicy",
		"/admin/ui/users/alice@hermex.test/syncpolicy",
	} {
		for _, v := range []string{"-1", "1e3"} {
			resp := htmxPUT(t, ts, path, session, csrf, url.Values{"MinDevicePasswordLength": {v}})
			body := wantBody(t, resp, http.StatusOK, path)
			wantContains(t, body, "MinDevicePasswordLength", path+" "+v+": the refused field is named")
		}
	}
	// A refused form stores no policy at any of the three levels.
	if len(d.defaultSyncPolicy) != 0 || d.setDomainSyncPolicyDomain != "" || len(store.syncPolicy) != 0 {
		t.Errorf("a refused form stored a policy: default %+v, domain %q, user %v",
			d.defaultSyncPolicy, d.setDomainSyncPolicyDomain, store.syncPolicy)
	}
}

// TestUIUserDetailShowsSyncPolicy proves the detail page renders the policy editor with
// the stored override pre-filled.
func TestUIUserDetailShowsSyncPolicy(t *testing.T) {
	store := &fakeStore{syncPolicy: map[string]easpolicy.Policy{
		"/mb/alice": {"MinDevicePasswordLength": 8},
	}}
	ts := adminServerStore(t, folderUserDir(), store)
	session, _ := loginCookies(t, ts)

	body := wantBody(t, authedGET(t, ts, "/admin/ui/users/alice@hermex.test", session), http.StatusOK, "ui user detail")
	for _, want := range []string{"ActiveSync device policy", `name="DevicePasswordEnabled"`, `name="MinDevicePasswordLength"`, `value="8"`} {
		if !strings.Contains(body, want) {
			t.Errorf("detail page sync-policy editor missing %q", want)
		}
	}
}

func TestSyncPolicyAppListsAPIAndForm(t *testing.T) {
	store := &fakeStore{}
	ts := adminServerStore(t, folderUserDir(), store)
	session, csrf := loginCookies(t, ts)

	okPayload := `{"DevicePasswordEnabled":1,"ApprovedApplicationList":["a94a8fe5ccb19ba61c4c0873d391e987982fbbd3","2jmj7l5rSw0yVb/vlWAYkK/YBwk="],"UnapprovedInROMApplicationList":["calc.exe"]}`
	wantStatus(t, authedPUT(t, ts, "/admin/users/alice@hermex.test/syncpolicy", session, csrf, okPayload), http.StatusNoContent, "set app lists JSON")
	if got, ok := store.setSyncPolicy.List(easpolicy.FieldApprovedApplicationList); !ok || len(got) != 2 {
		t.Fatalf("stored ApprovedApplicationList = %v (%v)", got, ok)
	}
	wantStatus(t, authedPUT(t, ts, "/admin/users/alice@hermex.test/syncpolicy", session, csrf, `{"ApprovedApplicationList":["bad-sha1"]}`), http.StatusBadRequest, "bad hash")
	wantStatus(t, authedPUT(t, ts, "/admin/users/alice@hermex.test/syncpolicy", session, csrf, `{"UnapprovedInROMApplicationList":["../evil.exe"]}`), http.StatusBadRequest, "path traversal")

	uiOK := htmxPUT(t, ts, "/admin/ui/users/alice@hermex.test/syncpolicy", session, csrf, url.Values{
		easpolicy.FieldApprovedApplicationList + "_mode":        {"set"},
		easpolicy.FieldApprovedApplicationList:                  {"a94a8fe5ccb19ba61c4c0873d391e987982fbbd3\n"},
		easpolicy.FieldUnapprovedInROMApplicationList + "_mode": {"set"},
		easpolicy.FieldUnapprovedInROMApplicationList:           {""},
	})
	wantContains(t, wantBody(t, uiOK, http.StatusOK, "ui app lists save"), "Saved", "ui app list save ok")
	if apps, ok := store.setSyncPolicy.List(easpolicy.FieldApprovedApplicationList); !ok || len(apps) != 1 {
		t.Fatalf("UI ApprovedApplicationList = %v (%v)", apps, ok)
	}
	if rom, ok := store.setSyncPolicy.List(easpolicy.FieldUnapprovedInROMApplicationList); !ok || len(rom) != 0 {
		t.Fatalf("UI explicit empty UnapprovedInROMApplicationList = %v (%v)", rom, ok)
	}

	uiBad := htmxPUT(t, ts, "/admin/ui/syncpolicy", session, csrf, url.Values{
		easpolicy.FieldApprovedApplicationList + "_mode": {"set"},
		easpolicy.FieldApprovedApplicationList:           {"invalid-hash"},
	})
	wantContains(t, wantBody(t, uiBad, http.StatusOK, "ui invalid hash"), easpolicy.FieldApprovedApplicationList, "refused field named")
}
