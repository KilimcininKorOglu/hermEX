package dav

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func TestWebDAVACLGrantRevokeAndPreconditions(t *testing.T) {
	aliceDir := provisioned(t, "alice")
	st, err := objectstore.OpenExisting(aliceDir)
	mustOK(t, err)
	mustOK(t, st.SetStoreOwners([]string{testUser}))
	mustClose(t, st)

	accs := directory.StaticAccounts{
		testUser:            {Password: testPass, MailboxPath: aliceDir},
		"bob@hermex.test":   {Password: testPass, MailboxPath: provisioned(t, "bob")},
		"outsider@evil.org": {Password: testPass, MailboxPath: provisioned(t, "outsider")},
	}
	ts := httptest.NewServer(NewServer(accs, accs, "hermex.test").Handler())
	t.Cleanup(ts.Close)

	cal := "/dav/calendars/" + testUser + "/calendar/"
	// Seed an event as owner.
	if code := authReq(t, ts, http.MethodPut, cal+"ev.ics", testUser, eventBody("ev")); code != http.StatusCreated {
		t.Fatalf("PUT event: %d", code)
	}
	// Grant read + write-content + bind to bob@hermex.test via ACL.
	grantXML := `<?xml version="1.0" encoding="utf-8"?>` +
		`<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:href>/dav/principals/bob@hermex.test/</D:href></D:principal>` +
		`<D:grant><D:privilege><D:read/></D:privilege><D:privilege><D:bind/></D:privilege><D:privilege><D:write-content/></D:privilege></D:grant></D:ace></D:acl>`
	if code := authReq(t, ts, "ACL", cal, testUser, grantXML); code != http.StatusOK {
		t.Fatalf("ACL grant failed: %d", code)
	}
	// Bob can now read alice's event and PROPFIND DAV:current-user-privilege-set (without seeing DAV:acl).
	if code := authReq(t, ts, http.MethodGet, cal+"ev.ics", "bob@hermex.test", ""); code != http.StatusOK {
		t.Fatalf("Bob GET after ACL grant = %d, want 200", code)
	}
	assertPropfindACLVisibility(t, ts, cal)
	assertACLPreconditionsRejected(t, ts, cal)

	// Revoke all non-protected ACEs by sending empty <D:acl/>.
	if code := authReq(t, ts, "ACL", cal, testUser, `<D:acl xmlns:D="DAV:"/>`); code != http.StatusOK {
		t.Fatalf("ACL revoke failed: %d", code)
	}
	if code := authReq(t, ts, http.MethodGet, cal+"ev.ics", "bob@hermex.test", ""); code != http.StatusForbidden {
		t.Fatalf("Bob GET after ACL revoke = %d, want 403", code)
	}
	verifyOwnerACEIntact(t, aliceDir)
}

func assertPropfindACLVisibility(t *testing.T, ts *httptest.Server, cal string) {
	t.Helper()
	pfReq := `<D:propfind xmlns:D="DAV:"><D:prop><D:acl/><D:supported-privilege-set/><D:acl-restrictions/><D:principal-collection-set/></D:prop></D:propfind>`
	ownerResp, ownerBody := authReqBody(t, ts, "PROPFIND", cal, testUser, pfReq)
	if ownerResp != http.StatusMultiStatus || !strings.Contains(ownerBody, "/dav/principals/bob@hermex.test/") {
		t.Fatalf("owner PROPFIND missing bob ACE (%d):\n%s", ownerResp, ownerBody)
	}
	if !strings.Contains(ownerBody, "supported-privilege-set") || !strings.Contains(ownerBody, "acl-restrictions") {
		t.Fatalf("PROPFIND missing ACL metadata:\n%s", ownerBody)
	}
	bobResp, bobBody := authPropfind(t, ts, cal, "bob@hermex.test")
	if bobResp != http.StatusMultiStatus || strings.Contains(bobBody, "<acl xmlns=\"DAV:\">") {
		t.Fatalf("non-owner Bob should not read full DAV:acl (%d):\n%s", bobResp, bobBody)
	}
}

func assertACLPreconditionsRejected(t *testing.T, ts *httptest.Server, cal string) {
	t.Helper()
	cases := []struct {
		name string
		xml  string
		want string
	}{
		{"deny", `<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:href>/dav/principals/bob@hermex.test/</D:href></D:principal><D:deny><D:privilege><D:read/></D:privilege></D:deny></D:ace></D:acl>`, "grant-only"},
		{"invert", `<D:acl xmlns:D="DAV:"><D:ace><D:invert><D:principal><D:href>/dav/principals/bob@hermex.test/</D:href></D:principal></D:invert><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>`, "no-invert"},
		{"protected", `<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:href>/dav/principals/` + testUser + `/</D:href></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>`, "no-protected-ace-conflict"},
		{"unknown_priv", `<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:href>/dav/principals/bob@hermex.test/</D:href></D:principal><D:grant><D:privilege><X:bogus xmlns:X="urn:test"/></D:privilege></D:grant></D:ace></D:acl>`, "not-supported-privilege"},
		{"cross_org", `<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:href>/dav/principals/outsider@evil.org/</D:href></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>`, "allowed-principal"},
		{"unknown_user", `<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:href>/dav/principals/nobody@hermex.test/</D:href></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>`, "recognized-principal"},
	}
	for _, tc := range cases {
		code, body := authReqBody(t, ts, "ACL", cal, testUser, tc.xml)
		if code != http.StatusForbidden || !strings.Contains(body, tc.want) {
			t.Errorf("%s: got %d %q, want 403 containing %q", tc.name, code, body, tc.want)
		}
	}
}

func verifyOwnerACEIntact(t *testing.T, aliceDir string) {
	t.Helper()
	st, err := objectstore.OpenExisting(aliceDir)
	mustOK(t, err)
	defer func() {
		if cerr := st.Close(); cerr != nil {
			t.Fatal(cerr)
		}
	}()
	rights, err := st.ResolvePermission(int64(mapi.PrivateFIDCalendar), testUser)
	mustOK(t, err)
	if rights&mapi.RightsAll != mapi.RightsAll {
		t.Fatalf("owner rights corrupted: %#x", rights)
	}
}

func authReqBody(t *testing.T, ts *httptest.Server, method, path, user, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth(user, testPass)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cerr := resp.Body.Close(); cerr != nil {
			t.Fatal(cerr)
		}
	}()
	bodyBytes, rerr := io.ReadAll(resp.Body)
	if rerr != nil {
		t.Fatal(rerr)
	}
	return resp.StatusCode, string(bodyBytes)
}

func authPropfind(t *testing.T, ts *httptest.Server, path, user string) (int, string) {
	t.Helper()
	req, err := http.NewRequest("PROPFIND", ts.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Depth", "0")
	req.SetBasicAuth(user, testPass)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cerr := resp.Body.Close(); cerr != nil {
			t.Fatal(cerr)
		}
	}()
	bodyBytes, rerr := io.ReadAll(resp.Body)
	if rerr != nil {
		t.Fatal(rerr)
	}
	return resp.StatusCode, string(bodyBytes)
}
