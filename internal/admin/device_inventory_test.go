package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/activesync"
	"hermex/internal/directory"
	"hermex/internal/easpolicy"
)

func deviceInventoryFixture() (*fakeDir, *fakeStore, string) {
	pol := easpolicy.Policy{}
	pol.SetInt("MinDevicePasswordLength", 8)
	key := easpolicy.Key(pol)
	d := &fakeDir{
		authOK:            true,
		uid:               7,
		roles:             []directory.AdminRole{{Role: directory.AdminSystem}},
		defaultSyncPolicy: pol,
		domains: []directory.DomainInfo{
			{ID: 1, Name: "one.test"},
			{ID: 2, Name: "two.test"},
		},
		users: []directory.UserInfo{
			{ID: 1, Username: "alice@one.test", DomainID: 1},
			{ID: 2, Username: "bob@one.test", DomainID: 1},
			{ID: 3, Username: "carol@two.test", DomainID: 2},
		},
		knownUsers: map[string]directory.UserDetail{
			"alice@one.test": {ID: 1, Username: "alice@one.test", DomainID: 1, Maildir: "/mb/alice"},
			"bob@one.test":   {ID: 2, Username: "bob@one.test", DomainID: 1, Maildir: "/mb/bob"},
			"carol@two.test": {ID: 3, Username: "carol@two.test", DomainID: 2, Maildir: "/mb/carol"},
		},
	}
	store := &fakeStore{
		devices: map[string][]activesync.DeviceInfo{
			"/mb/alice": {
				{
					DeviceID: "devA1", DeviceType: "iPhone", FriendlyName: "=CMD|' /C calc'!A0",
					Model: "iPhone16,1", OS: "iOS 18.1", OSLanguage: "tr-TR",
					PhoneNumber: "+905551112233", EnableOutboundSMS: "1",
					ASVersion: "16.1", LastSync: 1700000100, FoldersSynced: 4,
					WipeStatus: activesync.WipeStatusOK, AckedPolicyKey: key,
				},
			},
			"/mb/bob": {
				{
					DeviceID: "devB1", DeviceType: "Android", OS: "Android 15",
					ASVersion: "16.1", LastSync: 1700000200, WipeStatus: activesync.WipeStatusOK,
					PolicyStatus: activesync.PolicyComplianceNotCompliant,
				},
			},
			"/mb/carol": {
				{
					DeviceID: "devC1", DeviceType: "iPad", OS: "iPadOS 18",
					ASVersion: "16.1", LastSync: 1700000300, WipeStatus: activesync.WipeStatusPending,
				},
			},
		},
	}
	return d, store, key
}

func loginSession(t *testing.T, ts *httptest.Server) string {
	t.Helper()
	session, csrf := loginCookies(t, ts)
	if session == "" || csrf == "" {
		t.Fatal("loginCookies returned empty session or csrf")
	}
	return session
}

func fixtureDir(t *testing.T) *fakeDir {
	t.Helper()
	d, st, key := deviceInventoryFixture()
	if st == nil || key == "" {
		t.Fatal("deviceInventoryFixture returned empty store or key")
	}
	return d
}

func TestDeviceInventoryScopeFiltersAndExport(t *testing.T) {
	// Source: MDM device inventory API contract, multi-tenant domain scoping, and CWE-1236 CSV safety.
	d, store, key := deviceInventoryFixture()
	ts := adminServerStore(t, d, store)
	session := loginSession(t, ts)

	unauthResp, err := http.Get(ts.URL + "/admin/mobile-devices/inventory")
	mustNoErr(t, err, "unauth inventory GET")
	wantStatus(t, unauthResp, http.StatusUnauthorized, "unauth inventory")

	unauthExp, err := http.Get(ts.URL + "/admin/mobile-devices/export?format=csv")
	mustNoErr(t, err, "unauth export GET")
	wantStatus(t, unauthExp, http.StatusUnauthorized, "unauth export")

	assertSystemInventoryAndCSV(t, ts, session, key)
	assertDomainScopedInventory(t, store)
	assertInventoryReadErrorAndUI(t, store)
}

func assertSystemInventoryAndCSV(t *testing.T, ts *httptest.Server, session, key string) {
	t.Helper()
	body := wantBody(t, authedGET(t, ts, "/admin/mobile-devices/inventory", session), http.StatusOK, "inventory JSON")
	var parsed struct {
		Devices []DeviceInventoryRow `json:"devices"`
		Total   int                  `json:"total"`
	}
	mustNoErr(t, json.Unmarshal([]byte(body), &parsed), "decode inventory JSON")
	if parsed.Total != 3 || len(parsed.Devices) != 3 {
		t.Fatalf("inventory total=%d len=%d, want 3", parsed.Total, len(parsed.Devices))
	}
	if parsed.Devices[0].PolicyCompliance != activesync.PolicyComplianceCompliant || parsed.Devices[0].ExpectedPolicyKey != key {
		t.Errorf("alice device compliance = %+v", parsed.Devices[0])
	}
	if parsed.Devices[1].PolicyCompliance != activesync.PolicyComplianceNotCompliant {
		t.Errorf("bob device compliance = %q, want not_compliant", parsed.Devices[1].PolicyCompliance)
	}
	if parsed.Devices[2].PolicyCompliance != activesync.PolicyComplianceWipePending {
		t.Errorf("carol device compliance = %q, want wipe_pending", parsed.Devices[2].PolicyCompliance)
	}

	emptyBody := wantBody(t, authedGET(t, ts, "/admin/mobile-devices/inventory?os=Symbian", session), http.StatusOK, "empty inventory")
	wantContains(t, emptyBody, `"devices":[]`, "empty inventory serializes []")

	wantStatus(t, authedGET(t, ts, "/admin/mobile-devices/inventory?format=xml", session), http.StatusBadRequest, "bad format inventory")
	wantStatus(t, authedGET(t, ts, "/admin/mobile-devices/export?format=xml", session), http.StatusBadRequest, "bad format export")

	csvResp := authedGET(t, ts, "/admin/mobile-devices/export?format=csv&compliance=compliant", session)
	if ct := csvResp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/csv") {
		t.Fatalf("export CSV Content-Type = %q", ct)
	}
	csvBody := wantBody(t, csvResp, http.StatusOK, "export CSV")
	wantContains(t, csvBody, "'=CMD|' /C calc'!A0", "formula neutralized")
	wantContains(t, csvBody, "'+905551112233", "phone plus neutralized")
	if strings.Contains(csvBody, "carol@two.test") {
		t.Errorf("compliance=compliant CSV leaked carol: %s", csvBody)
	}
	if !strings.Contains(csvBody, "\r\n") {
		t.Errorf("CSV export missing RFC 4180 CRLF")
	}

	page := wantBody(t, authedGET(t, ts, "/admin/ui/mobile-devices/inventory", session), http.StatusOK, "inventory UI")
	wantContains(t, page, "alice@one.test", "inventory UI lists alice")
	wantContains(t, page, "Compliant", "inventory UI shows compliance label")
	wantContains(t, page, "/admin/mobile-devices/export?format=csv", "inventory UI has CSV link")
}

func assertDomainScopedInventory(t *testing.T, store *fakeStore) {
	t.Helper()
	d, _, key := deviceInventoryFixture()
	d.roles = []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}}
	ts := adminServerStore(t, d, store)
	session := loginSession(t, ts)

	body := wantBody(t, authedGET(t, ts, "/admin/mobile-devices/inventory", session), http.StatusOK, "domain inventory")
	wantContains(t, body, "alice@one.test", "domain admin sees own domain")
	wantContains(t, body, key, "domain admin sees policy key")
	if strings.Contains(body, "carol@two.test") {
		t.Fatalf("domain admin leaked cross-domain user carol: %s", body)
	}

	dNoRole := fixtureDir(t)
	dNoRole.roles = []directory.AdminRole{{Role: directory.AdminOrg, ScopeID: 1}}
	tsNo := adminServerStore(t, dNoRole, store)
	sessNo := loginSession(t, tsNo)
	wantStatus(t, authedGET(t, tsNo, "/admin/mobile-devices/inventory", sessNo), http.StatusForbidden, "org-role inventory")
	wantStatus(t, authedGET(t, tsNo, "/admin/mobile-devices/export?format=csv", sessNo), http.StatusForbidden, "org-role export")
	wantStatus(t, authedGET(t, tsNo, "/admin/ui/mobile-devices/inventory", sessNo), http.StatusForbidden, "org-role UI inventory")
}

func assertInventoryReadErrorAndUI(t *testing.T, store *fakeStore) {
	t.Helper()
	d := fixtureDir(t)
	d.readErrs = map[string]error{"ListUsers": errors.New("db down")}
	ts := adminServerStore(t, d, store)
	session := loginSession(t, ts)

	wantStatus(t, authedGET(t, ts, "/admin/mobile-devices/inventory", session), http.StatusInternalServerError, "inventory read failure")
	page := wantBody(t, authedGET(t, ts, "/admin/ui/mobile-devices/inventory", session), http.StatusOK, "inventory UI read failure")
	wantContains(t, page, "Could not read the device inventory.", "UI reports read error")
	if strings.Contains(page, "No devices found.") {
		t.Errorf("UI rendered failed read as empty: %s", page)
	}
}
