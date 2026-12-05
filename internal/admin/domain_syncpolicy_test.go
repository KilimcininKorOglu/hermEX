package admin

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/easpolicy"
)

// TestAdminGetDomainSyncPolicy proves a system admin reads a domain's device-policy
// override, resolved from the route's domain id to the stored-by-name policy.
func TestAdminGetDomainSyncPolicy(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}},
		domainDetail:     directory.DomainDetail{ID: 1, Name: "acme.test"},
		domainSyncPolicy: easpolicy.Policy{"MinDevicePasswordLength": 8},
	}
	ts := adminServer(t, d)
	session, _ := loginCookies(t, ts)
	wantStatus(t, authedGET(t, ts, "/admin/domains/1/syncpolicy", ""), http.StatusUnauthorized, "unauth get domain sync policy")
	body := wantBody(t, authedGET(t, ts, "/admin/domains/1/syncpolicy", session), http.StatusOK, "get domain sync policy")
	if !strings.Contains(body, "MinDevicePasswordLength") {
		t.Errorf("body = %s, want the policy field", body)
	}
}

// TestAdminSetDomainSyncPolicy proves a system admin writes a domain's override and
// that an unknown policy field is refused (it cannot be stored then dropped).
func TestAdminSetDomainSyncPolicy(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}},
		domainDetail: directory.DomainDetail{ID: 1, Name: "acme.test"},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	wantStatus(t, authedReq(t, ts, "PUT", "/admin/domains/1/syncpolicy", "", csrf, `{"MinDevicePasswordLength":8}`),
		http.StatusUnauthorized, "unauth set domain sync policy")
	wantEq(t, len(d.domainSyncPolicy), 0, "unauth set policy changed stored policy")

	wantStatus(t, authedReq(t, ts, "PUT", "/admin/domains/1/syncpolicy", session, csrf, `{"MinDevicePasswordLength":8}`),
		http.StatusNoContent, "set domain sync policy")
	if d.setDomainSyncPolicyDomain != "acme.test" || d.domainSyncPolicy["MinDevicePasswordLength"] != 8 {
		t.Errorf("set captured domain=%q policy=%v, want acme.test / field 8", d.setDomainSyncPolicyDomain, d.domainSyncPolicy)
	}

	if s := statusOf(authedReq(t, ts, "PUT", "/admin/domains/1/syncpolicy", session, csrf, `{"BogusField":1}`)); s != http.StatusBadRequest {
		t.Errorf("unknown policy field = %d, want 400", s)
	}
	// A count cannot be negative and a toggle is 0 or 1 ([MS-ASPROV] 2.2.2); the
	// stored override must stay the accepted one above.
	for _, bad := range []string{`{"MinDevicePasswordLength":-1}`, `{"DevicePasswordEnabled":2}`} {
		if s := statusOf(authedReq(t, ts, "PUT", "/admin/domains/1/syncpolicy", session, csrf, bad)); s != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", bad, s)
		}
	}
	if d.domainSyncPolicy["MinDevicePasswordLength"] != 8 {
		t.Errorf("a refused policy replaced the stored one: %v", d.domainSyncPolicy)
	}
}

// TestUIDomainSyncPolicySave proves the device-policy section on the domain detail
// page saves the override and acknowledges success.
func TestUIDomainSyncPolicySave(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}},
		domainDetail: directory.DomainDetail{ID: 1, Name: "acme.test"},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	wantStatus(t, htmxPUT(t, ts, "/admin/ui/domains/1/syncpolicy", "", csrf,
		url.Values{"MinDevicePasswordLength": {"8"}}), http.StatusUnauthorized, "unauth ui syncpolicy save")

	body := wantBody(t, htmxPUT(t, ts, "/admin/ui/domains/1/syncpolicy", session, csrf,
		url.Values{"MinDevicePasswordLength": {"8"}}), http.StatusOK, "ui domain sync policy save")
	if d.setDomainSyncPolicyDomain != "acme.test" || d.domainSyncPolicy["MinDevicePasswordLength"] != 8 {
		t.Errorf("save captured domain=%q policy=%v, want acme.test / field 8", d.setDomainSyncPolicyDomain, d.domainSyncPolicy)
	}
	if !strings.Contains(body, `class="ok"`) {
		t.Errorf("save response = %s, want a success acknowledgement", body)
	}

	// The form refuses what the JSON endpoint refuses ([MS-ASPROV] 2.2.2): a
	// negative count, a toggle other than 0 or 1, and a value that is no number.
	for _, bad := range []url.Values{
		{"MinDevicePasswordLength": {"-1"}},
		{"DevicePasswordEnabled": {"2"}},
		{"MinDevicePasswordLength": {"8x"}},
	} {
		body := wantBody(t, htmxPUT(t, ts, "/admin/ui/domains/1/syncpolicy", session, csrf, bad),
			http.StatusOK, "bad ui domain sync policy save")
		if strings.Contains(body, `class="ok"`) {
			t.Errorf("%v was acknowledged as saved", bad)
		}
		if d.domainSyncPolicy["MinDevicePasswordLength"] != 8 || len(d.domainSyncPolicy) != 1 {
			t.Errorf("%v replaced the stored policy: %v", bad, d.domainSyncPolicy)
		}
	}
}

func TestUIDomainSyncPolicyAppListsSave(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}},
		domainDetail: directory.DomainDetail{ID: 1, Name: "acme.test"},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	appResp := wantBody(t, htmxPUT(t, ts, "/admin/ui/domains/1/syncpolicy", session, csrf, url.Values{
		"MinDevicePasswordLength":                               {"8"},
		easpolicy.FieldApprovedApplicationList + "_mode":        {"set"},
		easpolicy.FieldApprovedApplicationList:                  {"2jmj7l5rSw0yVb/vlWAYkK/YBwk="},
		easpolicy.FieldUnapprovedInROMApplicationList + "_mode": {"set"},
		easpolicy.FieldUnapprovedInROMApplicationList:           {"games.exe"},
	}), http.StatusOK, "ui domain app lists save")
	if !strings.Contains(appResp, `class="ok"`) {
		t.Errorf("domain app list save = %s, want ok", appResp)
	}
	if rom, ok := d.domainSyncPolicy.List(easpolicy.FieldUnapprovedInROMApplicationList); !ok || len(rom) != 1 || rom[0] != "games.exe" {
		t.Errorf("stored domain ROM app list = %v (%v)", rom, ok)
	}
}
