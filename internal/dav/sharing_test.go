package dav

import (
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

// authReq performs an authenticated DAV request and returns the status code.
func authReq(t *testing.T, ts *httptest.Server, method, path, user, body string) int {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, ts.URL+path, r)
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth(user, testPass)
	if body != "" {
		req.Header.Set("Content-Type", "text/calendar")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	mustClose(t, resp.Body)
	return resp.StatusCode
}

// TestSharedCalendarDelegateAccess confirms collection sharing routes a delegate's
// request for an owner's principal to the owner's mailbox, while a non-delegate is
// forbidden (the OWASP A01 broken-access-control guard, #117). alice makes only bob a
// "write" delegate; bob reads/writes alice's calendar, carol cannot, and the write
// lands in alice's store rather than bob's own.
func TestSharedCalendarDelegateAccess(t *testing.T) {
	aliceDir := provisioned(t, "alice")
	bobDir := provisioned(t, "bob")
	carolDir := provisioned(t, "carol")
	grantWriteDelegate(t, aliceDir, "bob@hermex.test")

	accs := directory.StaticAccounts{
		testUser:            {Password: testPass, MailboxPath: aliceDir},
		"bob@hermex.test":   {Password: testPass, MailboxPath: bobDir},
		"carol@hermex.test": {Password: testPass, MailboxPath: carolDir},
	}
	ts := httptest.NewServer(NewServer(accs, accs, "hermex.test").Handler())
	t.Cleanup(ts.Close)

	aliceCal := "/dav/calendars/" + testUser + "/calendar/shared.ics"
	ev := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:s1\r\nSUMMARY:Shared\r\n" +
		"DTSTART:20260701T140000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"

	// bob (a delegate) writes into and reads from alice's calendar.
	if code := authReq(t, ts, "PUT", aliceCal, "bob@hermex.test", ev); code != http.StatusCreated {
		t.Fatalf("delegate PUT to owner calendar: status %d, want 201", code)
	}
	if code := authReq(t, ts, "GET", aliceCal, "bob@hermex.test", ""); code != http.StatusOK {
		t.Errorf("delegate GET from owner calendar: status %d, want 200", code)
	}

	// carol (NOT a delegate) is forbidden on alice's principal -- the access-control guard.
	if code := authReq(t, ts, "GET", aliceCal, "carol@hermex.test", ""); code != http.StatusForbidden {
		t.Errorf("non-delegate GET on owner principal: status %d, want 403", code)
	}
	if code := authReq(t, ts, "PUT", "/dav/calendars/"+testUser+"/calendar/x.ics", "carol@hermex.test", ev); code != http.StatusForbidden {
		t.Errorf("non-delegate PUT on owner principal: status %d, want 403", code)
	}

	// The write landed in ALICE's store, not bob's own: bob's own calendar lacks it.
	if code := authReq(t, ts, "GET", "/dav/calendars/bob@hermex.test/calendar/shared.ics", "bob@hermex.test", ""); code != http.StatusNotFound {
		t.Errorf("shared write must land in the owner store, not the delegate's: status %d, want 404", code)
	}
}

// TestNonDelegateIsRefusedOnEveryMethodAndSpelling sends every method a client
// can aim at another account's collections, and spellings of that account's
// principal a path check could miss (upper case, a percent-encoded '@', a dot
// segment through the caller's own principal). Each must be refused, and the
// owner's event must survive the attempted DELETE and MOVE.
func TestNonDelegateIsRefusedOnEveryMethodAndSpelling(t *testing.T) {
	accs := directory.StaticAccounts{
		testUser:            {Password: testPass, MailboxPath: provisioned(t, "alice")},
		"carol@hermex.test": {Password: testPass, MailboxPath: provisioned(t, "carol")},
	}
	ts := httptest.NewServer(NewServer(accs, accs, "hermex.test").Handler())
	t.Cleanup(ts.Close)
	event := "/dav/calendars/" + testUser + "/calendar/a.ics"
	ev := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:s1\r\nSUMMARY:S\r\n" +
		"DTSTART:20260701T140000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	if code := authReq(t, ts, "PUT", event, testUser, ev); code != http.StatusCreated {
		t.Fatalf("owner PUT: status %d, want 201", code)
	}
	for _, c := range []struct{ method, path string }{
		{"DELETE", event},
		{"MOVE", event},
		{"PROPFIND", "/dav/calendars/" + testUser + "/calendar/"},
		{"REPORT", "/dav/calendars/" + testUser + "/calendar/"},
		{"GET", "/dav/addressbooks/" + testUser + "/contacts/"},
		{"PROPFIND", "/dav/addressbooks/" + testUser + "/contacts/"},
		{"PROPFIND", "/dav/principals/" + testUser + "/"},
		{"GET", "/dav/calendars/" + strings.ToUpper(testUser) + "/calendar/a.ics"},
		{"GET", "/dav/calendars/" + strings.Replace(testUser, "@", "%40", 1) + "/calendar/a.ics"},
		{"GET", "/dav/calendars/carol@hermex.test/../" + testUser + "/calendar/a.ics"},
	} {
		if code := authReq(t, ts, c.method, c.path, "carol@hermex.test", ""); code != http.StatusForbidden {
			t.Errorf("non-delegate %s %s: status %d, want 403", c.method, c.path, code)
		}
	}
	if code := authReq(t, ts, "GET", event, testUser, ""); code != http.StatusOK {
		t.Errorf("owner GET after the refused writes: status %d, want 200", code)
	}
}

// grantWriteDelegate makes grantee a delegate of the mailbox at dir the way
// webmail does for a "write" delegate: on the delegate list, which only names a
// send-on-behalf delegate, and Editor on the delegate folders, which is what opens
// them.
func grantWriteDelegate(t *testing.T, dir, grantee string) {
	t.Helper()
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, st)
	if err := st.SetDelegates([]string{grantee}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetDelegateFolderRights(grantee, mapi.NormalizeRights(mapi.RightsEditor, true)); err != nil {
		t.Fatal(err)
	}
}

// provisioned creates an empty mailbox store and returns its directory.
func provisioned(t *testing.T, name string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), name)
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	mustClose(t, st)
	return dir
}

// authBody performs an authenticated request and returns the response body.
func authBody(t *testing.T, ts *httptest.Server, method, path, user, depth string) string {
	t.Helper()
	req, err := http.NewRequest(method, ts.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth(user, testPass)
	if depth != "" {
		req.Header.Set("Depth", depth)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return readBody(t, resp)
}

// TestSharedMailboxInHomeSet confirms a shared mailbox the caller is delegated into
// appears in the caller's calendar home-set under the owner's principal href, and is
// absent for a non-delegate (#117 verify: a sharee sees the shared collection).
func TestSharedMailboxInHomeSet(t *testing.T) {
	teamDir := filepath.Join(t.TempDir(), "team")
	bobDir := filepath.Join(t.TempDir(), "bob")
	carolDir := filepath.Join(t.TempDir(), "carol")
	for _, d := range []string{teamDir, bobDir, carolDir} {
		st, err := objectstore.Open(d)
		if err != nil {
			t.Fatal(err)
		}
		mustClose(t, st)
	}
	tst, err := objectstore.Open(teamDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := tst.SetDelegateFolderRights("bob@hermex.test", mapi.NormalizeRights(mapi.RightsReviewer, true)); err != nil {
		t.Fatal(err)
	}
	mustClose(t, tst)

	accs := directory.StaticAccounts{
		"team@hermex.test":  {Password: testPass, MailboxPath: teamDir, Shared: true},
		"bob@hermex.test":   {Password: testPass, MailboxPath: bobDir},
		"carol@hermex.test": {Password: testPass, MailboxPath: carolDir},
	}
	ts := httptest.NewServer(NewServer(accs, accs, "hermex.test").Handler())
	t.Cleanup(ts.Close)

	bobHome := authBody(t, ts, "PROPFIND", "/dav/calendars/bob@hermex.test/", "bob@hermex.test", "1")
	if !strings.Contains(bobHome, "/dav/calendars/team@hermex.test/calendar/") {
		t.Errorf("delegate's calendar home-set lacks the shared team calendar\n%s", bobHome)
	}

	carolHome := authBody(t, ts, "PROPFIND", "/dav/calendars/carol@hermex.test/", "carol@hermex.test", "1")
	if strings.Contains(carolHome, "team@hermex.test/calendar") {
		t.Errorf("non-delegate's home-set must not show the shared calendar\n%s", carolHome)
	}
}

func TestSharedCalendarViewPrivateItemsDAV(t *testing.T) {
	aliceDir := provisioned(t, "alice")
	bobDir := provisioned(t, "bob")
	grantWriteDelegate(t, aliceDir, "bob@hermex.test")
	setDAVBobViewPrivate(t, aliceDir, false)

	accs := directory.StaticAccounts{
		testUser:          {Password: testPass, MailboxPath: aliceDir},
		"bob@hermex.test": {Password: testPass, MailboxPath: bobDir},
	}
	ts := httptest.NewServer(NewServer(accs, accs, "hermex.test").Handler())
	t.Cleanup(ts.Close)

	pubURL := "/dav/calendars/" + testUser + "/calendar/pub-1.ics"
	privURL := "/dav/calendars/" + testUser + "/calendar/priv-1.ics"
	pubEv := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:pub-1\r\nSUMMARY:Public Ev\r\nDTSTART:20260701T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	privEv := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:priv-1\r\nCLASS:PRIVATE\r\nSUMMARY:Private Ev\r\nDTSTART:20260701T120000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	if c := authReq(t, ts, "PUT", pubURL, testUser, pubEv); c != http.StatusCreated {
		t.Fatalf("PUT pub status=%d", c)
	}
	if c := authReq(t, ts, "PUT", privURL, testUser, privEv); c != http.StatusCreated {
		t.Fatalf("PUT priv status=%d", c)
	}

	listBody := authBody(t, ts, "PROPFIND", "/dav/calendars/"+testUser+"/calendar/", "bob@hermex.test", "1")
	if !strings.Contains(listBody, "pub-1.ics") || strings.Contains(listBody, "priv-1.ics") {
		t.Fatalf("ViewPrivateItems=false PROPFIND leaked private item:\n%s", listBody)
	}
	repBody := reportDAVAsBob(t, ts, "/dav/calendars/"+testUser+"/calendar/",
		`<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:prop><D:getetag/><C:calendar-data/></D:prop><C:filter><C:comp-filter name="VCALENDAR"/></C:filter></C:calendar-query>`)
	if !strings.Contains(repBody, "Public Ev") || strings.Contains(repBody, "Private Ev") {
		t.Fatalf("ViewPrivateItems=false REPORT leaked private event:\n%s", repBody)
	}
	if code := authReq(t, ts, "GET", privURL, "bob@hermex.test", ""); code != http.StatusForbidden {
		t.Errorf("ViewPrivateItems=false direct GET = %d, want 403", code)
	}

	setDAVBobViewPrivate(t, aliceDir, true)
	if code := authReq(t, ts, "GET", privURL, "bob@hermex.test", ""); code != http.StatusOK {
		t.Errorf("ViewPrivateItems=true direct GET = %d, want 200", code)
	}
	listAllow := authBody(t, ts, "PROPFIND", "/dav/calendars/"+testUser+"/calendar/", "bob@hermex.test", "1")
	if !strings.Contains(listAllow, "priv-1.ics") {
		t.Errorf("ViewPrivateItems=true PROPFIND missing priv-1.ics:\n%s", listAllow)
	}
}

func setDAVBobViewPrivate(t *testing.T, dir string, allow bool) {
	t.Helper()
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, st)
	if err := st.SetDelegateSettings(objectstore.DelegateSettings{
		Flags: map[string]objectstore.DelegateFlags{"bob@hermex.test": {ViewPrivateItems: allow}},
	}); err != nil {
		t.Fatal(err)
	}
}

func reportDAVAsBob(t *testing.T, ts *httptest.Server, path, xmlBody string) string {
	t.Helper()
	req, err := http.NewRequest("REPORT", ts.URL+path, strings.NewReader(xmlBody))
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth("bob@hermex.test", testPass)
	req.Header.Set("Depth", "1")
	req.Header.Set("Content-Type", "application/xml")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return readBody(t, resp)
}
