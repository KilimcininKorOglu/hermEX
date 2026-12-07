package ews

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
)

// availabilityServer builds an EWS server over alice (the soapPost requester) and
// bob, returning their mailbox paths so a test can seed calendars and permissions.
func availabilityServer(t *testing.T) (*httptest.Server, map[string]string) {
	t.Helper()
	paths := map[string]string{
		"alice@hermex.test": provisionedDir(t),
		"bob@hermex.test":   provisionedDir(t),
	}
	accs := directory.StaticAccounts{
		"alice@hermex.test": {Password: testPass, MailboxPath: paths["alice@hermex.test"]},
		"bob@hermex.test":   {Password: testPass, MailboxPath: paths["bob@hermex.test"]},
	}
	ts := httptest.NewServer(NewServer(accs, accs, "mail.hermex.test").Handler())
	t.Cleanup(ts.Close)
	return ts, paths
}

// seedAppointment writes one calendar appointment with the given window, busy
// status, subject, and recurrence flag into the mailbox at path.
func seedAppointment(t *testing.T, path string, start, end time.Time, busyStatus int32, subject string, recurring bool) {
	t.Helper()
	st, err := objectstore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer mustCloseStore(t, st)
	ids, err := st.GetNamedPropIDs(true, []mapi.PropertyName{
		mapi.NameAppointmentStartWhole,
		mapi.NameAppointmentEndWhole,
		mapi.NameBusyStatus,
		mapi.NameRecurring,
	})
	if err != nil {
		t.Fatal(err)
	}
	props := mapi.PropertyValues{
		{Tag: namedTag(ids[0], mapi.PtSysTime), Value: mapi.UnixToNTTime(start)},
		{Tag: namedTag(ids[1], mapi.PtSysTime), Value: mapi.UnixToNTTime(end)},
		{Tag: namedTag(ids[2], mapi.PtLong), Value: busyStatus},
		{Tag: mapi.PrSubject, Value: subject},
	}
	if recurring {
		props = append(props, mapi.TaggedPropVal{Tag: namedTag(ids[3], mapi.PtBoolean), Value: true})
	}
	if _, err := st.CreateMessage(int64(mapi.PrivateFIDCalendar), &oxcmail.Message{Props: props}); err != nil {
		t.Fatal(err)
	}
}

// availabilityReq builds a GetUserAvailability SOAP request for one target over a
// time window. When withTZ is false the TimeZone element is omitted.
func availabilityReq(target, start, end string, withTZ bool) string {
	tz := ""
	if withTZ {
		tz = `<t:TimeZone><t:Bias>0</t:Bias></t:TimeZone>`
	}
	return wrapRequest(`<GetUserAvailabilityRequest xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `">` +
		tz +
		`<t:MailboxDataArray><t:MailboxData><t:Email><t:Address>` + target + `</t:Address></t:Email>` +
		`<t:AttendeeType>Required</t:AttendeeType></t:MailboxData></t:MailboxDataArray>` +
		`<t:FreeBusyViewOptions><t:TimeWindow>` +
		`<t:StartTime>` + start + `</t:StartTime><t:EndTime>` + end + `</t:EndTime>` +
		`</t:TimeWindow><t:RequestedView>Detailed</t:RequestedView></t:FreeBusyViewOptions>` +
		`</GetUserAvailabilityRequest>`)
}

const (
	winStart = "2026-06-19T10:00:00Z"
	winEnd   = "2026-06-19T11:00:00Z"
)

func availabilityPostOK(t *testing.T, ts *httptest.Server, body string) string {
	t.Helper()
	resp, out := soapPost(t, ts, body, true)
	wantEq(t, "GetUserAvailability HTTP status", resp.StatusCode, http.StatusOK)
	return out
}

// TestAvailabilityOwnerDetailed confirms a mailbox owner querying their own
// calendar always gets the detailed view, with appointment subject, the implicit
// owner access the seeded free/busy-simple default would otherwise withhold.
func TestAvailabilityOwnerDetailed(t *testing.T) {
	ts, paths := availabilityServer(t)
	start := time.Date(2026, 6, 19, 10, 15, 0, 0, time.UTC)
	end := time.Date(2026, 6, 19, 10, 45, 0, 0, time.UTC)
	seedAppointment(t, paths["alice@hermex.test"], start, end, 2, "Standup", false)

	unauthResp, unauthOut := soapPost(t, ts, availabilityReq("alice@hermex.test", winStart, winEnd, true), false)
	wantEq(t, "unauth GetUserAvailability HTTP status", unauthResp.StatusCode, http.StatusUnauthorized)
	wantNotContains(t, "unauth GetUserAvailability body", unauthOut, "Standup")

	out := availabilityPostOK(t, ts, availabilityReq("alice@hermex.test", winStart, winEnd, true))
	if !strings.Contains(out, `ResponseClass="Success"`) {
		t.Fatalf("not success: %s", out)
	}
	if !strings.Contains(out, ">Detailed<") {
		t.Errorf("owner self-query must yield Detailed view: %s", out)
	}
	if !strings.Contains(out, ">Busy</BusyType>") {
		t.Errorf("expected BusyType Busy: %s", out)
	}
	if !strings.Contains(out, "CalendarEventDetails") || !strings.Contains(out, ">Standup<") {
		t.Errorf("detailed view must carry the subject: %s", out)
	}
}

// TestAvailabilityCrossUserFreeBusy confirms a caller with only the seeded
// free/busy-simple default sees busy blocks but no appointment detail.
func TestAvailabilityCrossUserFreeBusy(t *testing.T) {
	ts, paths := availabilityServer(t)
	start := time.Date(2026, 6, 19, 10, 15, 0, 0, time.UTC)
	end := time.Date(2026, 6, 19, 10, 45, 0, 0, time.UTC)
	seedAppointment(t, paths["bob@hermex.test"], start, end, 2, "Private meeting", false)

	out := availabilityPostOK(t, ts, availabilityReq("bob@hermex.test", winStart, winEnd, true))
	if !strings.Contains(out, `ResponseClass="Success"`) {
		t.Fatalf("not success: %s", out)
	}
	if !strings.Contains(out, ">FreeBusy<") {
		t.Errorf("cross-user with free/busy-simple must yield FreeBusy view: %s", out)
	}
	if !strings.Contains(out, ">Busy</BusyType>") {
		t.Errorf("expected the busy block: %s", out)
	}
	if strings.Contains(out, "CalendarEventDetails") || strings.Contains(out, "Private meeting") {
		t.Errorf("free/busy-simple must not leak appointment detail: %s", out)
	}
}

// TestAvailabilityCrossUserDetailed confirms an exact free/busy-detailed grant
// to the caller yields the detailed view with subject, and, since the grant is
// keyed by the caller's authenticated address, that the resolver matches the
// permission username against the request's user form.
func TestAvailabilityCrossUserDetailed(t *testing.T) {
	ts, paths := availabilityServer(t)
	bob, err := objectstore.Open(paths["bob@hermex.test"])
	if err != nil {
		t.Fatal(err)
	}
	// Grant alice (the soapPost requester) an exact detailed free/busy right.
	if err := bob.ModifyPermissions(int64(mapi.PrivateFIDCalendar), false, []objectstore.PermissionChange{
		{Op: objectstore.PermAdd, Username: "alice@hermex.test", Rights: mapi.FrightsFreeBusyDetailed | mapi.FrightsVisible},
	}); err != nil {
		t.Fatal(err)
	}
	mustCloseStore(t, bob)
	start := time.Date(2026, 6, 19, 10, 15, 0, 0, time.UTC)
	end := time.Date(2026, 6, 19, 10, 45, 0, 0, time.UTC)
	seedAppointment(t, paths["bob@hermex.test"], start, end, 2, "Budget review", false)

	out := availabilityPostOK(t, ts, availabilityReq("bob@hermex.test", winStart, winEnd, true))
	if !strings.Contains(out, `ResponseClass="Success"`) {
		t.Fatalf("not success: %s", out)
	}
	if !strings.Contains(out, ">Detailed<") {
		t.Errorf("an exact FreeBusyDetailed grant must yield the Detailed view: %s", out)
	}
	if !strings.Contains(out, "CalendarEventDetails") || !strings.Contains(out, ">Budget review<") {
		t.Errorf("delegated detailed view must carry the subject: %s", out)
	}
}

// TestAvailabilityMultiMailbox confirms several mailboxes in one request pair 1:1
// with the response array in order, Outlook's scheduling assistant sends all
// attendees at once and relies on positional pairing.
func TestAvailabilityMultiMailbox(t *testing.T) {
	ts, paths := availabilityServer(t)
	// alice (owner) is permitted; strip bob's free/busy so he is denied.
	bob, err := objectstore.Open(paths["bob@hermex.test"])
	if err != nil {
		t.Fatal(err)
	}
	if err := bob.ModifyPermissions(int64(mapi.PrivateFIDCalendar), false, []objectstore.PermissionChange{
		{Op: objectstore.PermModify, MemberID: mapi.MemberIDDefault, Rights: mapi.FrightsVisible},
	}); err != nil {
		t.Fatal(err)
	}
	mustCloseStore(t, bob)

	inner := `<GetUserAvailabilityRequest xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `">` +
		`<t:TimeZone><t:Bias>0</t:Bias></t:TimeZone>` +
		`<t:MailboxDataArray>` +
		`<t:MailboxData><t:Email><t:Address>alice@hermex.test</t:Address></t:Email></t:MailboxData>` +
		`<t:MailboxData><t:Email><t:Address>bob@hermex.test</t:Address></t:Email></t:MailboxData>` +
		`</t:MailboxDataArray>` +
		`<t:FreeBusyViewOptions><t:TimeWindow>` +
		`<t:StartTime>` + winStart + `</t:StartTime><t:EndTime>` + winEnd + `</t:EndTime>` +
		`</t:TimeWindow></t:FreeBusyViewOptions></GetUserAvailabilityRequest>`
	out := availabilityPostOK(t, ts, wrapRequest(inner))

	okIdx := strings.Index(out, `ResponseClass="Success"`)
	errIdx := strings.Index(out, `ResponseClass="Error"`)
	if okIdx < 0 || errIdx < 0 {
		t.Fatalf("expected one Success and one Error response, got: %s", out)
	}
	if okIdx > errIdx {
		t.Errorf("responses must pair 1:1 in request order (alice before bob): %s", out)
	}
	if !strings.Contains(out, "ErrorFreeBusyGenerationFailed") {
		t.Errorf("bob (no free/busy right) must report ErrorFreeBusyGenerationFailed: %s", out)
	}
}

// TestAvailabilityDenied confirms a calendar whose default grant carries no
// free/busy right denies the caller per-mailbox (not an empty all-free view).
func TestAvailabilityDenied(t *testing.T) {
	ts, paths := availabilityServer(t)
	bob, err := objectstore.Open(paths["bob@hermex.test"])
	if err != nil {
		t.Fatal(err)
	}
	// Strip free/busy from bob's calendar default (leave only Visible).
	if err := bob.ModifyPermissions(int64(mapi.PrivateFIDCalendar), false, []objectstore.PermissionChange{
		{Op: objectstore.PermModify, MemberID: mapi.MemberIDDefault, Rights: mapi.FrightsVisible},
	}); err != nil {
		t.Fatal(err)
	}
	mustCloseStore(t, bob)

	out := availabilityPostOK(t, ts, availabilityReq("bob@hermex.test", winStart, winEnd, true))
	if !strings.Contains(out, `ResponseClass="Error"`) || !strings.Contains(out, "ErrorFreeBusyGenerationFailed") {
		t.Errorf("expected per-mailbox ErrorFreeBusyGenerationFailed: %s", out)
	}
	if strings.Contains(out, "FreeBusyView") {
		t.Errorf("denied response must not carry a FreeBusyView: %s", out)
	}
}

// TestAvailabilitySpanningEvent confirms an appointment that starts before the
// window and ends after it still appears, the overlap predicate, not containment.
func TestAvailabilitySpanningEvent(t *testing.T) {
	ts, paths := availabilityServer(t)
	start := time.Date(2026, 6, 19, 9, 0, 0, 0, time.UTC) // before the window
	end := time.Date(2026, 6, 19, 12, 0, 0, 0, time.UTC)  // after the window
	seedAppointment(t, paths["alice@hermex.test"], start, end, 2, "All morning", false)

	out := availabilityPostOK(t, ts, availabilityReq("alice@hermex.test", winStart, winEnd, true))
	if !strings.Contains(out, ">Busy</BusyType>") || !strings.Contains(out, ">All morning<") {
		t.Errorf("a window-spanning appointment must be reported: %s", out)
	}
}

// TestAvailabilityRecurringSkipped confirms a recurring series master is not
// emitted (its stored start/end is only the first instance; expansion is a v1 gap).
func TestAvailabilityRecurringSkipped(t *testing.T) {
	ts, paths := availabilityServer(t)
	start := time.Date(2026, 6, 19, 10, 15, 0, 0, time.UTC)
	end := time.Date(2026, 6, 19, 10, 45, 0, 0, time.UTC)
	seedAppointment(t, paths["alice@hermex.test"], start, end, 2, "Weekly sync", true)

	out := availabilityPostOK(t, ts, availabilityReq("alice@hermex.test", winStart, winEnd, true))
	if !strings.Contains(out, `ResponseClass="Success"`) {
		t.Fatalf("not success: %s", out)
	}
	if strings.Contains(out, "CalendarEvent>") || strings.Contains(out, "Weekly sync") {
		t.Errorf("recurring master must be skipped: %s", out)
	}
}

// TestAvailabilityEmptyIsDetailed confirms an empty calendar yields a "Detailed"
// view even for a non-detailed (cross-user free/busy-simple) caller, the
// all-of-over-empty quirk the reference preserves.
func TestAvailabilityEmptyIsDetailed(t *testing.T) {
	ts, paths := availabilityServer(t)
	// Touch bob's store so the folder tree (and the free/busy-simple default) exists,
	// but seed no appointment.
	if st, err := objectstore.Open(paths["bob@hermex.test"]); err != nil {
		t.Fatal(err)
	} else {
		mustCloseStore(t, st)
	}

	out := availabilityPostOK(t, ts, availabilityReq("bob@hermex.test", winStart, winEnd, true))
	if !strings.Contains(out, `ResponseClass="Success"`) {
		t.Fatalf("not success: %s", out)
	}
	if !strings.Contains(out, ">Detailed<") {
		t.Errorf("empty calendar must yield Detailed view type: %s", out)
	}
}

// TestAvailabilityNoTimeZone confirms a request without a TimeZone reports
// ErrorTimeZone per mailbox rather than faulting the whole request.
func TestAvailabilityNoTimeZone(t *testing.T) {
	ts, _ := availabilityServer(t)
	out := availabilityPostOK(t, ts, availabilityReq("bob@hermex.test", winStart, winEnd, false))
	if !strings.Contains(out, "ErrorTimeZone") {
		t.Errorf("missing TimeZone must yield ErrorTimeZone: %s", out)
	}
}

// TestAvailabilityRefusesAnOutOfRangeWindow confirms the TimeWindow limits of
// the EWS ResponseCode reference: a window larger than the 42-day default limit
// reports ErrorTimeIntervalTooBig, and an end before the start reports
// ErrorInvalidTimeInterval. Either is reported per mailbox, like ErrorTimeZone,
// and no free/busy is computed, so an oversized window cannot make the server
// scan a calendar across centuries.
func TestAvailabilityRefusesAnOutOfRangeWindow(t *testing.T) {
	ts, _ := availabilityServer(t)
	for _, c := range []struct{ name, start, end, code string }{
		{"43 days", "2026-06-01T00:00:00Z", "2026-07-14T00:00:00Z", "ErrorTimeIntervalTooBig"},
		{"centuries", "1970-01-01T00:00:00Z", "9999-12-31T00:00:00Z", "ErrorTimeIntervalTooBig"},
		{"inverted", winEnd, winStart, "ErrorInvalidTimeInterval"},
	} {
		out := availabilityPostOK(t, ts, availabilityReq("alice@hermex.test", c.start, c.end, true))
		if !strings.Contains(out, `ResponseClass="Error"`) || !strings.Contains(out, c.code) {
			t.Errorf("%s: want a per-mailbox %s, got: %s", c.name, c.code, out)
		}
		if strings.Contains(out, "FreeBusyView") {
			t.Errorf("%s: a refused window still carries a FreeBusyView: %s", c.name, out)
		}
	}
	// The limit itself is allowed.
	out := availabilityPostOK(t, ts, availabilityReq("alice@hermex.test", "2026-06-01T00:00:00Z", "2026-07-13T00:00:00Z", true))
	if !strings.Contains(out, `ResponseClass="Success"`) {
		t.Errorf("a 42-day window was refused: %s", out)
	}
}

// TestAvailabilityUnknownUser confirms an unresolvable target reports
// ErrorMailRecipientNotFound for that mailbox.
func TestAvailabilityUnknownUser(t *testing.T) {
	ts, _ := availabilityServer(t)
	out := availabilityPostOK(t, ts, availabilityReq("nobody@hermex.test", winStart, winEnd, true))
	if !strings.Contains(out, "ErrorMailRecipientNotFound") {
		t.Errorf("unknown target must yield ErrorMailRecipientNotFound: %s", out)
	}
}

// TestAvailabilityWindowEdges pins the window boundary, which is what a filter
// pushed into the store query could quietly change. The store's predicate is
// wider than the overlap test here on purpose; these are the appointments it
// lets through and the caller still has to drop.
func TestAvailabilityWindowEdges(t *testing.T) {
	ts, paths := availabilityServer(t)
	day := func(h, m int) time.Time { return time.Date(2026, 6, 19, h, m, 0, 0, time.UTC) }
	// Ends exactly when the window opens, and starts exactly when it closes:
	// neither occupies any part of the window.
	seedAppointment(t, paths["alice@hermex.test"], day(9, 0), day(10, 0), 2, "Ends at the edge", false)
	seedAppointment(t, paths["alice@hermex.test"], day(11, 0), day(12, 0), 2, "Starts at the edge", false)
	// Wholly outside, on both sides.
	seedAppointment(t, paths["alice@hermex.test"], day(7, 0), day(8, 0), 2, "Long before", false)
	seedAppointment(t, paths["alice@hermex.test"], day(15, 0), day(16, 0), 2, "Long after", false)
	// One minute inside, so the test fails if the window stops matching at all.
	seedAppointment(t, paths["alice@hermex.test"], day(10, 30), day(10, 31), 2, "Inside", false)

	out := availabilityPostOK(t, ts, availabilityReq("alice@hermex.test", winStart, winEnd, true))
	if !strings.Contains(out, ">Inside<") {
		t.Errorf("the appointment inside the window is missing: %s", out)
	}
	for _, subject := range []string{"Ends at the edge", "Starts at the edge", "Long before", "Long after"} {
		if strings.Contains(out, ">"+subject+"<") {
			t.Errorf("%q occupies no part of the window and must not be reported: %s", subject, out)
		}
	}
}

func seedPrivateAppointment(t *testing.T, path string, start, end time.Time, busyStatus int32, subject, location string) {
	t.Helper()
	st, err := objectstore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer mustCloseStore(t, st)
	ids, err := st.GetNamedPropIDs(true, []mapi.PropertyName{
		mapi.NameAppointmentStartWhole,
		mapi.NameAppointmentEndWhole,
		mapi.NameBusyStatus,
		mapi.NameAppointmentLocation,
	})
	if err != nil {
		t.Fatal(err)
	}
	props := mapi.PropertyValues{
		{Tag: namedTag(ids[0], mapi.PtSysTime), Value: mapi.UnixToNTTime(start)},
		{Tag: namedTag(ids[1], mapi.PtSysTime), Value: mapi.UnixToNTTime(end)},
		{Tag: namedTag(ids[2], mapi.PtLong), Value: busyStatus},
		{Tag: namedTag(ids[3], mapi.PtUnicode), Value: location},
		{Tag: mapi.PrSubject, Value: subject},
		{Tag: mapi.PrSensitivity, Value: int32(2)},
	}
	id, err := st.CreateMessage(int64(mapi.PrivateFIDCalendar), &oxcmail.Message{Props: props})
	if err != nil || id <= 0 {
		t.Fatalf("CreateMessage private: id=%d err=%v", id, err)
	}
}

func TestAvailabilityMergedFreeBusyPrecedenceAndWorkingHours(t *testing.T) {
	ts, paths := availabilityServer(t)
	day := func(h, m int) time.Time { return time.Date(2026, 6, 19, h, m, 0, 0, time.UTC) }
	// 12:00..14:00 OOF overlaps with 13:30..14:30 Busy, interval 60 min across 00..24
	// Expect slot 12-13=3, slot 13-14=3 (OOF>Busy), slot 14-15=2 (Busy).
	seedAppointment(t, paths["alice@hermex.test"], day(12, 0), day(14, 0), mapi.BusyOOF, "Away", false)
	seedAppointment(t, paths["alice@hermex.test"], day(13, 30), day(14, 30), mapi.BusyBusy, "Sync", false)

	st, err := objectstore.Open(paths["alice@hermex.test"])
	if err != nil {
		t.Fatal(err)
	}
	mustSetWorkHoursEWS(t, st)
	mustCloseStore(t, st)

	body := wrapRequest(`<GetUserAvailabilityRequest xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `">` +
		`<t:TimeZone><t:Bias>0</t:Bias></t:TimeZone>` +
		`<t:MailboxDataArray><t:MailboxData><t:Email><t:Address>alice@hermex.test</t:Address></t:Email></t:MailboxData></t:MailboxDataArray>` +
		`<t:FreeBusyViewOptions><t:TimeWindow>` +
		`<t:StartTime>2026-06-19T00:00:00Z</t:StartTime><t:EndTime>2026-06-20T00:00:00Z</t:EndTime>` +
		`</t:TimeWindow><t:MergedFreeBusyIntervalInMinutes>60</t:MergedFreeBusyIntervalInMinutes>` +
		`<t:RequestedView>DetailedMerged</t:RequestedView></t:FreeBusyViewOptions></GetUserAvailabilityRequest>`)
	out := availabilityPostOK(t, ts, body)
	wantMerged := ">000000000000332000000000<"
	if !strings.Contains(out, wantMerged) {
		t.Fatalf("expected MergedFreeBusy %s, got: %s", wantMerged, out)
	}
	if !strings.Contains(out, "<StartTimeInMinutes>510</StartTimeInMinutes>") || !strings.Contains(out, "<EndTimeInMinutes>1050</EndTimeInMinutes>") {
		t.Fatalf("expected custom WorkingHours in response, got: %s", out)
	}
}

func mustSetWorkHoursEWS(t *testing.T, st *objectstore.Store) {
	t.Helper()
	const xmlPayload = `<Root xmlns="WorkingHours.xsd"><WorkHoursVersion1>` +
		`<TimeZone><Bias>-180</Bias><Name>Europe/Istanbul</Name></TimeZone>` +
		`<TimeSlot><Start>08:30:00</Start><End>17:30:00</End></TimeSlot>` +
		`<WorkDays>Monday Tuesday Wednesday Thursday Friday</WorkDays>` +
		`</WorkHoursVersion1></Root>`
	props := mapi.PropertyValues{
		{Tag: mapi.PrMessageClass, Value: "IPM.Configuration.WorkHours"},
		{Tag: mapi.PrAssociated, Value: true},
		{Tag: mapi.PrRoamingDatatypes, Value: int32(2)},
		{Tag: mapi.PrRoamingXmlStream, Value: []byte(xmlPayload)},
	}
	whID, err := st.CreateMessage(int64(mapi.PrivateFIDCalendar), &oxcmail.Message{Props: props})
	if err != nil || whID <= 0 {
		t.Fatalf("CreateMessage workhours: id=%d err=%v", whID, err)
	}
}

func TestAvailabilityPrivateAppointmentMasking(t *testing.T) {
	ts, paths := availabilityServer(t)
	bob, err := objectstore.Open(paths["bob@hermex.test"])
	if err != nil {
		t.Fatal(err)
	}
	if err := bob.ModifyPermissions(int64(mapi.PrivateFIDCalendar), false, []objectstore.PermissionChange{
		{Op: objectstore.PermAdd, Username: "alice@hermex.test", Rights: mapi.FrightsFreeBusyDetailed | mapi.FrightsVisible},
	}); err != nil {
		t.Fatal(err)
	}
	mustCloseStore(t, bob)

	start := time.Date(2026, 6, 19, 10, 15, 0, 0, time.UTC)
	end := time.Date(2026, 6, 19, 10, 45, 0, 0, time.UTC)
	seedPrivateAppointment(t, paths["bob@hermex.test"], start, end, mapi.BusyBusy, "Secret Therapy", "Private Office")
	seedPrivateAppointment(t, paths["alice@hermex.test"], start, end, mapi.BusyBusy, "My Private Note", "Home")

	// Cross-user detailed query must strip Subject & Location when IsPrivate=true ([MS-OXWAVLS] 3.1.4.1.3.10).
	bobOut := availabilityPostOK(t, ts, availabilityReq("bob@hermex.test", winStart, winEnd, true))
	if !strings.Contains(bobOut, "<IsPrivate>true</IsPrivate>") {
		t.Fatalf("expected IsPrivate true: %s", bobOut)
	}
	if strings.Contains(bobOut, "Secret Therapy") || strings.Contains(bobOut, "Private Office") {
		t.Fatalf("non-owner private appointment leaked subject/location: %s", bobOut)
	}

	// Owner self-query keeps own private Subject & Location.
	aliceOut := availabilityPostOK(t, ts, availabilityReq("alice@hermex.test", winStart, winEnd, true))
	if !strings.Contains(aliceOut, ">My Private Note<") || !strings.Contains(aliceOut, "<IsPrivate>true</IsPrivate>") {
		t.Fatalf("owner private appointment details missing: %s", aliceOut)
	}
}
