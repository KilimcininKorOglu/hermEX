package dav

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/holidays"
)

type holidayFakeAccounts struct {
	directory.StaticAccounts
	packs  []directory.UserHolidayPack
	events map[string][]holidays.Event
}

func (f *holidayFakeAccounts) EffectiveHolidayPacksForUser(email string) ([]directory.UserHolidayPack, error) {
	if !strings.EqualFold(email, testUser) {
		return []directory.UserHolidayPack{}, nil
	}
	return f.packs, nil
}

func (f *holidayFakeAccounts) ListHolidayPackEvents(code, startDate, endDate string) ([]holidays.Event, error) {
	evs := f.events[strings.ToUpper(code)]
	out := make([]holidays.Event, 0, len(evs))
	for _, ev := range evs {
		if startDate != "" && endDate != "" && (ev.EndDate <= startDate || ev.StartDate >= endDate) {
			continue
		}
		out = append(out, ev)
	}
	return out, nil
}

func newHolidayDAVServer(t *testing.T) *Server {
	t.Helper()
	accs := seedMailbox(t)
	trEvs, ok := holidays.BuiltinEvents("TR", 2026, 2026)
	if !ok {
		t.Fatalf("missing TR 2026 events")
	}
	fa := &holidayFakeAccounts{
		StaticAccounts: accs,
		packs: []directory.UserHolidayPack{{
			Pack:       holidays.Pack{Code: "TR", Name: "Turkey Public Holidays", Timezone: "Europe/Istanbul", DefaultColor: "#e11d48", Enabled: true, Version: 2, EventCount: len(trEvs)},
			Subscribed: true,
			IsDefault:  true,
			Color:      "#e11d48",
		}},
		events: map[string][]holidays.Event{"TR": trEvs},
	}
	return NewServer(fa, fa, "dav.test")
}

func holidayReq(t *testing.T, srv *Server, method, path, body string, hdrs map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.SetBasicAuth(testUser, testPass)
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func TestCalDAVHolidayReadOnlyCollection(t *testing.T) {
	srv := newHolidayDAVServer(t)
	base := "/dav/calendars/" + testUser + "/"

	pfHome := holidayReq(t, srv, "PROPFIND", base, "", map[string]string{"Depth": "1"})
	if pfHome.Code != http.StatusMultiStatus || !strings.Contains(pfHome.Body.String(), "holidays-tr/") {
		t.Fatalf("PROPFIND home = %d:\n%s", pfHome.Code, pfHome.Body.String())
	}
	if !strings.Contains(pfHome.Body.String(), "<read") {
		t.Fatalf("holiday collection missing read privilege:\n%s", pfHome.Body.String())
	}

	coll := base + "holidays-tr/"
	getICS := holidayReq(t, srv, http.MethodGet, coll, "", nil)
	if getICS.Code != http.StatusOK || !strings.Contains(getICS.Body.String(), "TRANSP:TRANSPARENT") {
		t.Fatalf("GET collection = %d:\n%s", getICS.Code, getICS.Body.String())
	}

	qBody := `<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:prop><D:getetag/><C:calendar-data/></D:prop><C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"><C:time-range start="20260401T000000Z" end="20260501T000000Z"/></C:comp-filter></C:comp-filter></C:filter></C:calendar-query>`
	qRec := holidayReq(t, srv, "REPORT", coll, qBody, map[string]string{"Content-Type": "application/xml"})
	if qRec.Code != http.StatusMultiStatus || !strings.Contains(qRec.Body.String(), "20260423") {
		t.Fatalf("REPORT query = %d:\n%s", qRec.Code, qRec.Body.String())
	}

	assertHolidaySyncAndGuards(t, srv, coll, base)
}

func assertHolidaySyncAndGuards(t *testing.T, srv *Server, coll, base string) {
	t.Helper()
	syncInit := `<D:sync-collection xmlns:D="DAV:"><D:sync-token/></D:sync-collection>`
	r1 := holidayReq(t, srv, "REPORT", coll, syncInit, map[string]string{"Content-Type": "application/xml"})
	if r1.Code != http.StatusMultiStatus || !strings.Contains(r1.Body.String(), "hermex:holiday:2") {
		t.Fatalf("sync init = %d:\n%s", r1.Code, r1.Body.String())
	}
	syncSame := `<D:sync-collection xmlns:D="DAV:"><D:sync-token>hermex:holiday:2</D:sync-token></D:sync-collection>`
	r2 := holidayReq(t, srv, "REPORT", coll, syncSame, map[string]string{"Content-Type": "application/xml"})
	if r2.Code != http.StatusMultiStatus || strings.Contains(r2.Body.String(), "20260423") {
		t.Fatalf("sync unchanged should omit events: %d\n%s", r2.Code, r2.Body.String())
	}
	fb := `<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav"><C:time-range start="20260401T000000Z" end="20260501T000000Z"/></C:free-busy-query>`
	fbRec := holidayReq(t, srv, "REPORT", coll, fb, map[string]string{"Content-Type": "application/xml"})
	if fbRec.Code != http.StatusOK || strings.Contains(fbRec.Body.String(), "FREEBUSY:") {
		t.Fatalf("free-busy-query should return empty VFREEBUSY: %d\n%s", fbRec.Code, fbRec.Body.String())
	}
	assertHolidayReadOnlyGuards(t, srv, coll, base)
}

func assertHolidayReadOnlyGuards(t *testing.T, srv *Server, coll, base string) {
	t.Helper()
	for _, m := range []string{http.MethodPut, http.MethodDelete, "PROPPATCH", "MKCALENDAR", "ACL"} {
		target := coll + "evil.ics"
		if m == "MKCALENDAR" {
			target = base + "holidays-xx/"
		}
		rec := holidayReq(t, srv, m, target, "data", nil)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "need-privileges") {
			t.Fatalf("%s on holiday path = %d %s, want 403 need-privileges", m, rec.Code, rec.Body.String())
		}
	}
	otherRec := holidayReq(t, srv, http.MethodGet, "/dav/calendars/other@example.com/holidays-tr/", "", nil)
	if otherRec.Code != http.StatusForbidden {
		t.Fatalf("cross-user holiday GET = %d, want 403", otherRec.Code)
	}
}
