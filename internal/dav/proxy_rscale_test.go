package dav

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/directory"
)

type proxyTestAccounts struct {
	directory.StaticAccounts
	shared []directory.SharedMailbox
}

func (p proxyTestAccounts) SharedMailboxes(string) ([]directory.SharedMailbox, error) {
	// Mirror SQLDirectory: SharedMailboxes excludes normal user accounts;
	// ScopedMailboxes (inherited from StaticAccounts) includes them.
	return nil, nil
}

type davReply struct {
	code int
	hdrs http.Header
	body string
}

func davDo(t *testing.T, ts *httptest.Server, method, path, user, body string, headers map[string]string) davReply {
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
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, rErr := io.ReadAll(resp.Body)
	mustClose(t, resp.Body)
	if rErr != nil {
		t.Fatal(rErr)
	}
	return davReply{code: resp.StatusCode, hdrs: resp.Header, body: string(raw)}
}

func newProxyTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	aliceDir := provisioned(t, "alice")
	bobDir := provisioned(t, "bob")
	carolDir := provisioned(t, "carol")
	accs := proxyTestAccounts{
		StaticAccounts: directory.StaticAccounts{
			testUser:            {Password: testPass, MailboxPath: aliceDir},
			"bob@hermex.test":   {Password: testPass, MailboxPath: bobDir},
			"carol@hermex.test": {Password: testPass, MailboxPath: carolDir},
		},
		shared: []directory.SharedMailbox{
			{Address: testUser, StorePath: aliceDir},
		},
	}
	ts := httptest.NewServer(NewServer(accs, accs, "hermex.test").Handler())
	t.Cleanup(ts.Close)
	return ts
}

func TestCalDAVProxyDiscoveryProppatchAndExpand(t *testing.T) {
	// Source: Apple caldav-proxy §5.1-§5.4 and RFC 3253 §3.8 expand-property.
	ts := newProxyTestServer(t)
	opt := davDo(t, ts, "OPTIONS", "/dav/", testUser, "", nil)
	if !strings.Contains(opt.hdrs.Get("DAV"), "calendar-proxy") {
		t.Fatalf("DAV header %q missing calendar-proxy", opt.hdrs.Get("DAV"))
	}
	aliceP := "/dav/principals/" + testUser + "/"
	pf := davDo(t, ts, "PROPFIND", aliceP, testUser, "", map[string]string{"Depth": "1"})
	if pf.code != http.StatusMultiStatus || !strings.Contains(pf.body, "<collection") || !strings.Contains(pf.body, "calendar-proxy-read") || !strings.Contains(pf.body, "calendar-proxy-write") {
		t.Fatalf("principal Depth:1 unexpected: %d\n%s", pf.code, pf.body)
	}
	assertProxySecurityRefusals(t, ts, aliceP)
	assertProxyReadWriteLifecycle(t, ts, aliceP)
}

func assertProxySecurityRefusals(t *testing.T, ts *httptest.Server, aliceP string) {
	t.Helper()
	readGrp := aliceP + "calendar-proxy-read/"
	if res := davDo(t, ts, "PROPFIND", readGrp, "bob@hermex.test", "", map[string]string{"Depth": "0"}); res.code != http.StatusForbidden {
		t.Fatalf("non-owner PROPFIND proxy group = %d, want 403", res.code)
	}
	badUnknown := `<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop><D:group-member-set><D:href>/dav/principals/nobody@hermex.test/</D:href></D:group-member-set></D:prop></D:set></D:propertyupdate>`
	if res := davDo(t, ts, "PROPPATCH", readGrp, testUser, badUnknown, nil); res.code != http.StatusForbidden || !strings.Contains(res.body, "recognized-principal") {
		t.Fatalf("unknown proxy member = %d %s, want 403 recognized-principal", res.code, res.body)
	}
	badProp := `<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop><D:displayname>Nope</D:displayname></D:prop></D:set></D:propertyupdate>`
	if res := davDo(t, ts, "PROPPATCH", readGrp, testUser, badProp, nil); res.code != http.StatusMultiStatus || !strings.Contains(res.body, "403 Forbidden") || !strings.Contains(res.body, "<displayname") {
		t.Fatalf("protected prop on proxy group = %d %s", res.code, res.body)
	}
}

func assertProxyReadWriteLifecycle(t *testing.T, ts *httptest.Server, aliceP string) {
	t.Helper()
	readGrp := aliceP + "calendar-proxy-read/"
	bobP := "/dav/principals/bob@hermex.test/"
	addBob := `<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop><D:group-member-set><D:href>/dav/principals/bob@hermex.test/</D:href></D:group-member-set></D:prop></D:set></D:propertyupdate>`
	if res := davDo(t, ts, "PROPPATCH", readGrp, testUser, addBob, nil); res.code != http.StatusMultiStatus || !strings.Contains(res.body, "200 OK") {
		t.Fatalf("PROPPATCH add read proxy failed: %d %s", res.code, res.body)
	}
	pfFor := `<D:propfind xmlns:D="DAV:" xmlns:CS="http://calendarserver.org/ns/"><D:prop><CS:calendar-proxy-read-for/><CS:calendar-proxy-write-for/></D:prop></D:propfind>`
	if res := davDo(t, ts, "PROPFIND", bobP, "bob@hermex.test", pfFor, map[string]string{"Depth": "0"}); res.code != http.StatusMultiStatus || !strings.Contains(res.body, aliceP) {
		t.Fatalf("calendar-proxy-read-for missing alice: %d %s", res.code, res.body)
	}
	// allprop MUST omit calendar-proxy-read-for (caldav-proxy §5.3.1).
	if res := davDo(t, ts, "PROPFIND", bobP, "bob@hermex.test", "", map[string]string{"Depth": "0"}); strings.Contains(res.body, "calendar-proxy-read-for") {
		t.Fatalf("allprop leaked calendar-proxy-read-for: %s", res.body)
	}
	exp := `<D:expand-property xmlns:D="DAV:"><D:property name="calendar-proxy-read-for"><D:property name="displayname"/></D:property></D:expand-property>`
	if res := davDo(t, ts, "REPORT", bobP, "bob@hermex.test", exp, nil); res.code != http.StatusMultiStatus || !strings.Contains(res.body, testUser) {
		t.Fatalf("expand-property failed: %d %s", res.code, res.body)
	}
	assertProxyPromotionAndRevocation(t, ts, aliceP, addBob)
}

func assertProxyPromotionAndRevocation(t *testing.T, ts *httptest.Server, aliceP, addBob string) {
	t.Helper()
	writeGrp := aliceP + "calendar-proxy-write/"
	if res := davDo(t, ts, "PROPPATCH", writeGrp, testUser, addBob, nil); res.code != http.StatusMultiStatus {
		t.Fatalf("PROPPATCH add write proxy failed: %d", res.code)
	}
	ev := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:p1\r\nDTSTART:20260701T100000Z\r\nSUMMARY:Ok\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	if res := davDo(t, ts, "PUT", "/dav/calendars/"+testUser+"/calendar/p1.ics", "bob@hermex.test", ev, map[string]string{"Content-Type": "text/calendar"}); res.code != http.StatusCreated {
		t.Fatalf("write proxy PUT failed: %d, want 201", res.code)
	}
	removeBob := `<D:propertyupdate xmlns:D="DAV:"><D:remove><D:prop><D:group-member-set/></D:prop></D:remove></D:propertyupdate>`
	if res := davDo(t, ts, "PROPPATCH", writeGrp, testUser, removeBob, nil); res.code != http.StatusMultiStatus {
		t.Fatalf("PROPPATCH remove write proxy failed: %d", res.code)
	}
	if res := davDo(t, ts, "PUT", "/dav/calendars/"+testUser+"/calendar/p2.ics", "bob@hermex.test", ev, map[string]string{"Content-Type": "text/calendar"}); res.code != http.StatusForbidden {
		t.Fatalf("removed proxy PUT = %d, want 403", res.code)
	}
}

func TestCalDAVRScalePropertyValidationAndExpand(t *testing.T) {
	// Source: RFC 7529 §4, §4.3.3, §10, and §10.1.
	ts := newProxyTestServer(t)
	calURL := "/dav/calendars/" + testUser + "/calendar/"
	assertSupportedRScaleSetProp(t, ts, calURL)
	assertRScalePutValidation(t, ts, calURL)
	assertHebrewExpand(t, ts, calURL)
}

func assertSupportedRScaleSetProp(t *testing.T, ts *httptest.Server, calURL string) {
	t.Helper()
	if res := davDo(t, ts, "PROPFIND", calURL, testUser, "", map[string]string{"Depth": "0"}); strings.Contains(res.body, "supported-rscale-set") {
		t.Fatalf("supported-rscale-set leaked in allprop: %s", res.body)
	}
	pfRS := `<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:prop><C:supported-rscale-set/></D:prop></D:propfind>`
	rs := davDo(t, ts, "PROPFIND", calURL, testUser, pfRS, map[string]string{"Depth": "0"})
	if rs.code != http.StatusMultiStatus || !strings.Contains(rs.body, "HEBREW") || !strings.Contains(rs.body, "ISLAMIC-CIVIL") || !strings.Contains(rs.body, "PERSIAN") {
		t.Fatalf("supported-rscale-set missing entries: %d %s", rs.code, rs.body)
	}
}

func assertRScalePutValidation(t *testing.T, ts *httptest.Server, calURL string) {
	t.Helper()
	chinese := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:ch1\r\nDTSTART;VALUE=DATE:20130210\r\nRRULE:RSCALE=CHINESE;FREQ=YEARLY\r\nSUMMARY:CNY\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	if res := davDo(t, ts, "PUT", calURL+"ch1.ics", testUser, chinese, map[string]string{"Content-Type": "text/calendar"}); res.code != http.StatusForbidden || !strings.Contains(res.body, "supported-rscale") {
		t.Fatalf("unsupported RSCALE PUT = %d %s, want 403 supported-rscale", res.code, res.body)
	}
	badSkip := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:sk1\r\nDTSTART;VALUE=DATE:20120229\r\nRRULE:FREQ=YEARLY;SKIP=FORWARD\r\nSUMMARY:Bad\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	if res := davDo(t, ts, "PUT", calURL+"sk1.ics", testUser, badSkip, map[string]string{"Content-Type": "text/calendar"}); res.code != http.StatusBadRequest {
		t.Fatalf("SKIP without RSCALE PUT = %d, want 400", res.code)
	}
}

func assertHebrewExpand(t *testing.T, ts *httptest.Server, calURL string) {
	t.Helper()
	hebrew := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:hb1\r\nDTSTART;VALUE=DATE:20140208\r\nDTEND;VALUE=DATE:20140209\r\nRRULE:RSCALE=HEBREW;FREQ=YEARLY;BYMONTH=5L;BYMONTHDAY=8;SKIP=FORWARD\r\nSUMMARY:Anniv\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	if res := davDo(t, ts, "PUT", calURL+"hb1.ics", testUser, hebrew, map[string]string{"Content-Type": "text/calendar"}); res.code != http.StatusCreated {
		t.Fatalf("Hebrew PUT = %d, want 201", res.code)
	}
	exp := `<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:prop><C:calendar-data><C:expand start="20140101T000000Z" end="20181231T000000Z"/></C:calendar-data></D:prop><D:href>` + calURL + `hb1.ics</D:href></C:calendar-multiget>`
	expRes := davDo(t, ts, "REPORT", calURL, testUser, exp, nil)
	for _, want := range []string{"20140208", "20150227", "20160217", "20170306", "20180223"} {
		if expRes.code != http.StatusMultiStatus || !strings.Contains(expRes.body, want) {
			t.Fatalf("Hebrew expand missing %s: %d\n%s", want, expRes.code, expRes.body)
		}
	}
}
