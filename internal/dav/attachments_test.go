package dav

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/antivirus"
	"hermex/internal/avtest"
	"hermex/internal/directory"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
)

func TestCalendarAvailabilityProppatchSyncAndFreeBusy(t *testing.T) {
	aliceDir := provisioned(t, "alice")
	accs := directory.StaticAccounts{
		testUser:          {Password: testPass, MailboxPath: aliceDir},
		"bob@hermex.test": {Password: testPass, MailboxPath: provisioned(t, "bob")},
	}
	ts := httptest.NewServer(NewServer(accs, accs, "hermex.test").Handler())
	t.Cleanup(ts.Close)

	availICS := strings.Join([]string{
		"BEGIN:VCALENDAR",
		"VERSION:2.0",
		"BEGIN:VAVAILABILITY",
		"UID:avail-1",
		"DTSTAMP:20260101T000000Z",
		"BUSYTYPE:BUSY-UNAVAILABLE",
		"BEGIN:AVAILABLE",
		"UID:slot-1",
		"DTSTAMP:20260101T000000Z",
		"DTSTART:20260105T090000Z",
		"DTEND:20260105T170000Z",
		"RRULE:FREQ=WEEKLY;BYDAY=MO,TU,WE,TH,FR",
		"END:AVAILABLE",
		"END:VAVAILABILITY",
		"END:VCALENDAR",
	}, "\r\n") + "\r\n"

	patchXML := `<?xml version="1.0" encoding="utf-8"?>` +
		`<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">` +
		`<D:set><D:prop><C:calendar-availability>` + availICS + `</C:calendar-availability></D:prop></D:set></D:propertyupdate>`

	// PROPPATCH on scheduling inbox persists availability and syncs WorkHours.
	code, _ := authReqBody(t, ts, "PROPPATCH", "/dav/calendars/"+testUser+"/inbox/", testUser, patchXML)
	if code != http.StatusMultiStatus {
		t.Fatalf("PROPPATCH inbox availability = %d, want 207", code)
	}

	// PROPFIND home set returns calendar-availability + managed attachment caps.
	pfCode, pfBody := authPropfind(t, ts, "/dav/calendars/"+testUser+"/", testUser)
	if pfCode != http.StatusMultiStatus || !strings.Contains(pfBody, "calendar-availability") || !strings.Contains(pfBody, "max-attachment-size") {
		t.Fatalf("home PROPFIND missing availability/caps (%d):\n%s", pfCode, pfBody)
	}

	// free-busy-query REPORT includes BUSY-UNAVAILABLE outside working hours.
	fbQuery := `<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav"><C:time-range start="20260105T000000Z" end="20260106T000000Z"/></C:free-busy-query>`
	fbCode, fbBody := authReqBody(t, ts, "REPORT", "/dav/calendars/"+testUser+"/calendar/", testUser, fbQuery)
	if fbCode != http.StatusOK || !strings.Contains(fbBody, "BUSY-UNAVAILABLE:20260105T000000Z/20260105T090000Z") {
		t.Fatalf("free-busy-query missing availability span (%d):\n%s", fbCode, fbBody)
	}
	assertWorkHoursSynced(t, aliceDir, 9*60, 17*60)

	// Invalid VEVENT inside calendar-availability returns 403 valid-calendar-data.
	badPatch := `<?xml version="1.0" encoding="utf-8"?><D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:set><D:prop><C:calendar-availability>BEGIN:VCALENDAR&#10;BEGIN:VEVENT&#10;END:VEVENT&#10;END:VCALENDAR</C:calendar-availability></D:prop></D:set></D:propertyupdate>`
	badCode, badBody := authReqBody(t, ts, "PROPPATCH", "/dav/calendars/"+testUser+"/", testUser, badPatch)
	if badCode != http.StatusForbidden || !strings.Contains(badBody, "valid-calendar-data") {
		t.Fatalf("invalid availability got %d %q, want 403 valid-calendar-data", badCode, badBody)
	}
}

func assertWorkHoursSynced(t *testing.T, mailbox string, wantStart, wantEnd int) {
	t.Helper()
	st, err := objectstore.OpenExisting(mailbox)
	mustOK(t, err)
	defer func() {
		if cerr := st.Close(); cerr != nil {
			t.Fatal(cerr)
		}
	}()
	wh, found, err := st.GetWorkHours()
	mustOK(t, err)
	if !found || wh.StartMinute != wantStart || wh.EndMinute != wantEnd || len(wh.WorkDays) != 5 {
		t.Fatalf("unexpected WorkHours after availability sync: found=%v %+v", found, wh)
	}
	// Updating WorkHours refreshes synthesized availability via PROPFIND after clearing stored dead prop.
	wh.StartMinute = 8 * 60
	mustOK(t, st.SetWorkHours(wh))
	if _, hasRaw, gerr := st.GetCalendarAvailability(); gerr != nil || hasRaw {
		t.Fatalf("expected SetWorkHours to clear dead availability cache, got hasRaw=%v err=%v", hasRaw, gerr)
	}
}

func TestManagedAttachmentsLifecycleAndGuards(t *testing.T) {
	accs := directory.StaticAccounts{
		testUser:            {Password: testPass, MailboxPath: provisioned(t, "alice")},
		"bob@hermex.test":   {Password: testPass, MailboxPath: provisioned(t, "bob")},
		"outsider@evil.org": {Password: testPass, MailboxPath: provisioned(t, "outsider")},
	}
	srv := NewServer(accs, accs, "hermex.test")
	srv.SetMaxAttachmentBytes(1024)
	srv.SetMaxAttachmentsPerResource(2)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	evURL := "/dav/calendars/" + testUser + "/calendar/mtg.ics"
	if code := authReq(t, ts, http.MethodPut, evURL, testUser, scheduledBody()); code != http.StatusCreated {
		t.Fatalf("PUT event: %d", code)
	}
	// Add PDF attachment with Prefer: return=representation.
	pdfBytes := []byte("%PDF-1.4\n%test\n")
	resp, body := doPostAttach(t, ts, evURL+"?action=attachment-add", testUser, `attachment; filename="agenda.pdf"`, "application/pdf", pdfBytes, true)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("attachment-add status %d: %s", resp.StatusCode, body)
	}
	mid := resp.Header.Get("Cal-Managed-ID")
	loc := resp.Header.Get("Content-Location")
	unfolded := strings.ReplaceAll(strings.ReplaceAll(body, "\r\n ", ""), "\r\n\t", "")
	if mid == "" || loc == "" || !strings.Contains(unfolded, "MANAGED-ID="+mid) {
		t.Fatalf("missing Cal-Managed-ID / Content-Location / ATTACH: id=%q loc=%q\n%s", mid, loc, body)
	}
	// Oversize upload returns 403 max-attachment-size.
	overResp, overBody := doPostAttach(t, ts, evURL+"?action=attachment-add", testUser, `attachment; filename="big.bin"`, "application/octet-stream", bytes.Repeat([]byte("A"), 2048), false)
	if overResp.StatusCode != http.StatusForbidden || !strings.Contains(overBody, "max-attachment-size") {
		t.Fatalf("oversize attachment = %d %q, want 403 max-attachment-size", overResp.StatusCode, overBody)
	}

	assertManagedDownloadAccess(t, ts, loc)
	assertManagedUpdateAndRemove(t, ts, evURL, mid, pdfBytes)
}

func assertManagedDownloadAccess(t *testing.T, ts *httptest.Server, loc string) {
	t.Helper()
	// Attendee bob@hermex.test may download; outsider@evil.org is forbidden.
	bobReq, err := http.NewRequest(http.MethodGet, ts.URL+loc, nil)
	if err != nil {
		t.Fatal(err)
	}
	bobReq.SetBasicAuth("bob@hermex.test", testPass)
	bobResp, err := http.DefaultClient.Do(bobReq)
	if err != nil {
		t.Fatal(err)
	}
	if cerr := bobResp.Body.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	if bobResp.StatusCode != http.StatusOK || bobResp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("attendee download = %d nosniff=%q", bobResp.StatusCode, bobResp.Header.Get("X-Content-Type-Options"))
	}
	if code, _ := authReqBody(t, ts, http.MethodGet, loc, "outsider@evil.org", ""); code != http.StatusForbidden {
		t.Fatalf("outsider download = %d, want 403", code)
	}
}

func assertNonOrganizerCannotMutateAttach(t *testing.T, ts *httptest.Server, payload []byte) {
	t.Helper()
	bobCopy := "/dav/calendars/bob@hermex.test/calendar/mtg.ics"
	if code := authReq(t, ts, http.MethodPut, bobCopy, "bob@hermex.test", scheduledBody()); code != http.StatusCreated {
		t.Fatalf("bob PUT copy: %d", code)
	}
	attResp, attBody := doPostAttach(t, ts, bobCopy+"?action=attachment-add", "bob@hermex.test", `attachment; filename="a.pdf"`, "application/pdf", payload, false)
	if attResp.StatusCode != http.StatusForbidden || !strings.Contains(attBody, "organizer-allowed") {
		t.Fatalf("attendee add on non-organizer copy = %d %q, want 403 organizer-allowed", attResp.StatusCode, attBody)
	}
}

func assertManagedUpdateAndRemove(t *testing.T, ts *httptest.Server, evURL, mid string, payload []byte) {
	t.Helper()
	assertNonOrganizerCannotMutateAttach(t, ts, payload)
	// Update rotates managed-id.
	upResp, upBody := doPostAttach(t, ts, evURL+"?action=attachment-update&managed-id="+mid, testUser, `attachment; filename="v2.pdf"`, "application/pdf", payload, false)
	if upResp.StatusCode != http.StatusNoContent {
		t.Fatalf("attachment-update = %d %q, want 204", upResp.StatusCode, upBody)
	}
	newID := upResp.Header.Get("Cal-Managed-ID")
	if newID == "" || newID == mid {
		t.Fatalf("expected rotated Cal-Managed-ID, got %q (old %q)", newID, mid)
	}
	// Reject fabricated MANAGED-ID on PUT.
	badPut := strings.Replace(eventBody("mtg"), "END:VEVENT", "ATTACH;MANAGED-ID=fake-id:https://x/y\r\nEND:VEVENT", 1)
	if putCode, putBody := authReqBody(t, ts, http.MethodPut, evURL, testUser, badPut); putCode != http.StatusForbidden || !strings.Contains(putBody, "valid-managed-id-parameter") {
		t.Fatalf("PUT bogus MANAGED-ID = %d %q, want 403 valid-managed-id-parameter", putCode, putBody)
	}
	// Remove deletes cleanly.
	rmResp, rmBody := doPostAttach(t, ts, evURL+"?action=attachment-remove&managed-id="+newID, testUser, "", "", nil, false)
	if rmResp.StatusCode != http.StatusNoContent {
		t.Fatalf("attachment-remove = %d %q, want 204", rmResp.StatusCode, rmBody)
	}
	if code, getBody := authReqBody(t, ts, http.MethodGet, "/dav/attachments/"+testUser+"/"+newID, testUser, ""); code != http.StatusNotFound {
		t.Fatalf("removed attachment GET = %d %q, want 404", code, getBody)
	}
}

type davScanDir struct{}

func (davScanDir) GetDomainAVScan(string) (bool, bool, error)   { return true, false, nil }
func (davScanDir) DomainID(string) (int64, bool, error)         { return 1, true, nil }
func (davScanDir) DomainOrgAdminEmails(int64) ([]string, error) { return nil, nil }
func (davScanDir) QuarantineMessage(directory.QuarantineEntry) (int64, error) {
	return 1, nil
}

func TestManagedAttachmentClamAVRejection(t *testing.T) {
	accs := directory.StaticAccounts{
		testUser: {Password: testPass, MailboxPath: provisioned(t, "alice")},
	}
	sc, err := antivirus.New(avtest.Clamd(t, avtest.Infected))
	if err != nil {
		t.Fatal(err)
	}
	quarDir := t.TempDir()
	mta.SetScanner(sc, davScanDir{}, func(int64) string { return quarDir + "/q.eml" }, "hermex.test", nil)
	t.Cleanup(func() { mta.SetScanner(nil, nil, nil, "", nil) })

	ts := httptest.NewServer(NewServer(accs, accs, "hermex.test").Handler())
	t.Cleanup(ts.Close)

	evURL := "/dav/calendars/" + testUser + "/calendar/av.ics"
	if code := authReq(t, ts, http.MethodPut, evURL, testUser, eventBody("av")); code != http.StatusCreated {
		t.Fatalf("PUT event: %d", code)
	}
	resp, _ := doPostAttach(t, ts, evURL+"?action=attachment-add", testUser, `attachment; filename="eicar.txt"`, "text/plain", []byte("virus-payload"), false)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("infected attachment status = %d, want 403", resp.StatusCode)
	}
}

func scheduledBody() string {
	return "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\nBEGIN:VEVENT\r\n" +
		"UID:sched-1\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260105T100000Z\r\nDTEND:20260105T110000Z\r\n" +
		"ORGANIZER:mailto:" + testUser + "\r\nATTENDEE:mailto:bob@hermex.test\r\nSUMMARY:Sync\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
}

func doPostAttach(t *testing.T, ts *httptest.Server, path, user, disp, ct string, payload []byte, prefer bool) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, ts.URL+path, bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth(user, testPass)
	if disp != "" {
		req.Header.Set("Content-Disposition", disp)
	}
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	if prefer {
		req.Header.Set("Prefer", "return=representation")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	_, rerr := buf.ReadFrom(resp.Body)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if cerr := resp.Body.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	return resp, buf.String()
}
