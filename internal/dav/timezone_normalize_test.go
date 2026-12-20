package dav

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func davAuthReqHeader(t *testing.T, ts *httptest.Server, method, path, user, body string, hdrs map[string]string) (int, http.Header, string) {
	t.Helper()
	req, err := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
	mustOK(t, err)
	req.SetBasicAuth(user, testPass)
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	mustOK(t, err)
	defer func() {
		if cerr := resp.Body.Close(); cerr != nil {
			t.Fatal(cerr)
		}
	}()
	raw, err := io.ReadAll(resp.Body)
	mustOK(t, err)
	return resp.StatusCode, resp.Header, string(raw)
}

func TestCalDAVPutNormalizesAndHeaderStripsStandardVTimezone(t *testing.T) {
	accs := directory.StaticAccounts{
		testUser: {Password: testPass, MailboxPath: provisioned(t, "alice")},
	}
	ts := httptest.NewServer(NewServer(accs, accs, "hermex.test").Handler())
	t.Cleanup(ts.Close)

	putICS := strings.Join([]string{
		"BEGIN:VCALENDAR",
		"VERSION:2.0",
		"PRODID:-//Client//Test//EN",
		"BEGIN:VTIMEZONE",
		"TZID:/mozilla.org/20050126_1/Europe/Berlin",
		"BEGIN:STANDARD",
		"DTSTART:19701025T030000",
		"TZOFFSETFROM:+0200",
		"TZOFFSETTO:+0100",
		"END:STANDARD",
		"END:VTIMEZONE",
		"BEGIN:VEVENT",
		"UID:tz-caldav-1",
		"DTSTAMP:20260301T080000Z",
		"DTSTART;TZID=/mozilla.org/20050126_1/Europe/Berlin:20260316T090000",
		"DTEND;TZID=/mozilla.org/20050126_1/Europe/Berlin:20260316T100000",
		"RRULE:FREQ=WEEKLY;COUNT=4",
		"SUMMARY:Normalized Series",
		"END:VEVENT",
		"END:VCALENDAR",
		"",
	}, "\r\n")

	evPath := "/dav/calendars/" + testUser + "/calendar/tz-caldav-1.ics"
	putCode, _, putBody := davAuthReqHeader(t, ts, http.MethodPut, evPath, testUser, putICS, map[string]string{"Content-Type": "text/calendar"})
	if putCode != http.StatusCreated {
		t.Fatalf("PUT = %d (%s), want 201", putCode, putBody)
	}

	getCode, getHdr, getBody := davAuthReqHeader(t, ts, http.MethodGet, evPath, testUser, "", nil)
	if getCode != http.StatusOK {
		t.Fatalf("GET = %d, want 200", getCode)
	}
	if !strings.Contains(getBody, "TZID:Europe/Berlin") || !strings.Contains(getBody, "X-LIC-LOCATION:Europe/Berlin") || strings.Contains(getBody, "/mozilla.org/") {
		t.Fatalf("GET body not normalized:\n%s", getBody)
	}
	if !strings.Contains(getHdr.Get("Vary"), "CalDAV-Timezones") {
		t.Fatalf("missing Vary: CalDAV-Timezones header, got %v", getHdr.Values("Vary"))
	}

	stripCode, _, stripBody := davAuthReqHeader(t, ts, http.MethodGet, evPath, testUser, "", map[string]string{"CalDAV-Timezones": "F"})
	if stripCode != http.StatusOK {
		t.Fatalf("GET CalDAV-Timezones:F = %d, want 200", stripCode)
	}
	if strings.Contains(stripBody, "BEGIN:VTIMEZONE") || !strings.Contains(stripBody, "DTSTART;TZID=Europe/Berlin:20260316T090000") {
		t.Fatalf("RFC 7809 strip failed:\n%s", stripBody)
	}
}

func TestCalDAVTimezonePropertiesAndReport(t *testing.T) {
	accs := directory.StaticAccounts{
		testUser: {Password: testPass, MailboxPath: provisioned(t, "alice")},
	}
	ts := httptest.NewServer(NewServer(accs, accs, "hermex.test").Handler())
	t.Cleanup(ts.Close)

	calPath := "/dav/calendars/" + testUser + "/calendar/"
	assertCalDAVTimezoneProppatch(t, ts, calPath)
	assertCalDAVRecurringReport(t, ts, calPath)
}

func assertCalDAVTimezoneProppatch(t *testing.T, ts *httptest.Server, calPath string) {
	t.Helper()
	patchID := `<?xml version="1.0" encoding="utf-8"?><D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:set><D:prop><C:calendar-timezone-id>W. Europe Standard Time</C:calendar-timezone-id></D:prop></D:set></D:propertyupdate>`
	code, patchHdr, patchBody := davAuthReqHeader(t, ts, "PROPPATCH", calPath, testUser, patchID, nil)
	if code != http.StatusMultiStatus || patchHdr == nil {
		t.Fatalf("PROPPATCH calendar-timezone-id = %d (%s), want 207", code, patchBody)
	}
	pfCode, pfBody := authPropfind(t, ts, calPath, testUser)
	if pfCode != http.StatusMultiStatus || !strings.Contains(pfBody, "Europe/Berlin") || !strings.Contains(pfBody, "calendar-timezone-id") {
		t.Fatalf("PROPFIND missing normalized calendar-timezone-id (%d):\n%s", pfCode, pfBody)
	}
	badID := `<?xml version="1.0" encoding="utf-8"?><D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:set><D:prop><C:calendar-timezone-id>Mars/Olympus</C:calendar-timezone-id></D:prop></D:set></D:propertyupdate>`
	badCode, _, badBody := davAuthReqHeader(t, ts, "PROPPATCH", calPath, testUser, badID, nil)
	if badCode != http.StatusForbidden || !strings.Contains(badBody, "valid-timezone") {
		t.Fatalf("invalid calendar-timezone-id = %d %q, want 403 valid-timezone", badCode, badBody)
	}
}

func assertCalDAVRecurringReport(t *testing.T, ts *httptest.Server, calPath string) {
	t.Helper()
	recurICS := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:recur-q-1\r\nDTSTAMP:20260301T080000Z\r\nDTSTART;TZID=Europe/Berlin:20260316T090000\r\nDTEND;TZID=Europe/Berlin:20260316T100000\r\nRRULE:FREQ=WEEKLY;COUNT=5\r\nSUMMARY:April Check\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	putCode, putHdr, putBody := davAuthReqHeader(t, ts, http.MethodPut, calPath+"recur-q-1.ics", testUser, recurICS, nil)
	if putCode != http.StatusCreated || putHdr == nil {
		t.Fatalf("PUT recurring = %d (%s), want 201", putCode, putBody)
	}
	reportXML := `<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">` +
		`<C:timezone-id>Europe/Berlin</C:timezone-id>` +
		`<D:prop><D:getetag/><C:calendar-data/></D:prop>` +
		`<C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">` +
		`<C:time-range start="20260405T000000Z" end="20260408T000000Z"/>` +
		`</C:comp-filter></C:comp-filter></C:filter></C:calendar-query>`
	repCode, _, repBody := davAuthReqHeader(t, ts, "REPORT", calPath, testUser, reportXML, map[string]string{"CalDAV-Timezones": "F"})
	if repCode != http.StatusMultiStatus || !strings.Contains(repBody, "recur-q-1.ics") {
		t.Fatalf("REPORT recurring time-range missed week 4 (%d):\n%s", repCode, repBody)
	}
	if strings.Contains(repBody, "BEGIN:VTIMEZONE") {
		t.Fatalf("REPORT with CalDAV-Timezones:F kept standard VTIMEZONE:\n%s", repBody)
	}
}
