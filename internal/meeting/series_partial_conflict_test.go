package meeting

import (
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcical"
	"hermex/internal/oxcmail"
)

func seedRecurringRequest(t *testing.T, st *objectstore.Store, ics string) int64 {
	t.Helper()
	msg, err := oxcical.Import([]byte(ics), oxcical.Options{Resolver: st.GetNamedPropIDs})
	if err != nil {
		t.Fatalf("import recurring request: %v", err)
	}
	id, err := st.CreateMessage(int64(mapi.PrivateFIDInbox), msg)
	if err != nil {
		t.Fatalf("store recurring request: %v", err)
	}
	return id
}

func organizerInboxRaw(t *testing.T, accounts directory.Accounts) string {
	t.Helper()
	orgDir, ok := accounts.Resolve("organizer@hermex.test")
	if !ok {
		t.Fatal("organizer mailbox missing")
	}
	st, err := objectstore.OpenExisting(orgDir)
	if err != nil {
		t.Fatalf("open organizer store: %v", err)
	}
	defer mustClose(t, st, "organizer store")
	objs, err := st.ListFolderObjects(int64(mapi.PrivateFIDInbox))
	if err != nil || len(objs) == 0 {
		t.Fatalf("expected reply in organizer inbox, got %d (err %v)", len(objs), err)
	}
	uid, found, err := st.MessageUIDByID(int64(mapi.PrivateFIDInbox), objs[0].ID)
	if err != nil || !found {
		t.Fatalf("lookup reply uid: found=%v err=%v", found, err)
	}
	raw, err := st.GetMessageRaw(int64(mapi.PrivateFIDInbox), uid)
	if err != nil {
		t.Fatalf("read reply raw: %v", err)
	}
	return string(raw)
}

func weeklyRoomSeriesICS(uid string, count int) string {
	return strings.Join([]string{
		"BEGIN:VCALENDAR",
		"VERSION:2.0",
		"METHOD:REQUEST",
		"BEGIN:VEVENT",
		"UID:" + uid,
		"DTSTAMP:20260301T080000Z",
		"DTSTART;TZID=Europe/Berlin:20260316T090000",
		"DTEND;TZID=Europe/Berlin:20260316T100000",
		"RRULE:FREQ=WEEKLY;COUNT=4",
		"SUMMARY:Weekly Boardroom Sync",
		"ORGANIZER:mailto:organizer@hermex.test",
		"ATTENDEE;CUTYPE=ROOM;RSVP=TRUE:mailto:room@hermex.test",
		"END:VEVENT",
		"END:VCALENDAR",
		"",
	}, "\r\n")
}

func mustRespStatus(t *testing.T, st *objectstore.Store, reqID int64) int32 {
	t.Helper()
	rtags, err := ResolveTags(st)
	if err != nil {
		t.Fatal(err)
	}
	respPV, err := st.GetMessageProperties(reqID, rtags.Resp)
	if err != nil {
		t.Fatal(err)
	}
	return longVal(respPV, rtags.Resp)
}

func bookedOccurrences(t *testing.T, st *objectstore.Store, uid string) []oxcical.Span {
	t.Helper()
	rtags, err := ResolveTags(st)
	if err != nil {
		t.Fatal(err)
	}
	calID, found := findCalendarByUID(st, rtags.UID, uid)
	if !found {
		t.Fatal("partial accept did not file calendar series")
	}
	msg, err := st.OpenMessage(calID)
	if err != nil {
		t.Fatal(err)
	}
	ical, err := oxcical.Export(msg, oxcical.Options{Resolver: st.GetNamedPropIDs})
	if err != nil {
		t.Fatal(err)
	}
	spans, rec := oxcical.OccurrencesIn(ical,
		time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC),
	)
	if !rec {
		t.Fatal("expected recurring series in room calendar")
	}
	return spans
}

// TestSeriesPartialConflictFullDeclineReportsOnlyConflictingDates verifies the
// default behavior: when AllowPartialSeriesAccept is off, the room declines the
// whole series and reports only the conflicting occurrence date.
func TestSeriesPartialConflictFullDeclineReportsOnlyConflictingDates(t *testing.T) {
	st, tags, accounts := apSetup(t, objectstore.MeetingConfig{
		AutoAccept:      true,
		DeclineConflict: true,
	})
	seedAppointment(t, st, tags, "blocker-w3",
		time.Date(2026, 3, 30, 7, 0, 0, 0, time.UTC),
		time.Date(2026, 3, 30, 8, 0, 0, 0, time.UTC),
		busyBusy,
	)
	reqID := seedRecurringRequest(t, st, weeklyRoomSeriesICS("series-decline-1", 4))
	handled, err := AutoProcess(st, accounts, nil, "room@hermex.test", reqID)
	if err != nil || !handled {
		t.Fatalf("AutoProcess = (%v, %v), want (true, nil)", handled, err)
	}
	if got := mustRespStatus(t, st, reqID); got != ResponseDeclined {
		t.Fatalf("response status = %d, want declined", got)
	}
	raw := organizerInboxRaw(t, accounts)
	if !strings.Contains(raw, "2026-03-30T07:00Z") && !strings.Contains(raw, "2026-03-30 07:00 UTC") {
		t.Fatalf("reply did not list conflicting week 3 date:\n%s", raw)
	}
	if strings.Contains(raw, "2026-03-16T08:00Z") || strings.Contains(raw, "2026-03-23T08:00Z") {
		t.Fatalf("reply erroneously listed non-conflicting dates:\n%s", raw)
	}
}

// TestSeriesPartialAcceptExcludesConflictsAndPreventsDoubleBooking verifies
// partial acceptance books only conflict-free instances via EXDATE and rejects a
// later conflicting booking on one of the accepted weeks.
func TestSeriesPartialAcceptExcludesConflictsAndPreventsDoubleBooking(t *testing.T) {
	st, tags, accounts := apSetup(t, objectstore.MeetingConfig{
		AutoAccept:               true,
		DeclineConflict:          true,
		AllowPartialSeriesAccept: true,
		MaxConflictInstances:     2,
		MaxConflictPercent:       50,
		ConflictHorizonDays:      180,
	})
	seedAppointment(t, st, tags, "blocker-w3",
		time.Date(2026, 3, 30, 7, 0, 0, 0, time.UTC),
		time.Date(2026, 3, 30, 8, 0, 0, 0, time.UTC),
		busyBusy,
	)
	reqID := seedRecurringRequest(t, st, weeklyRoomSeriesICS("series-partial-1", 4))
	handled, err := AutoProcess(st, accounts, nil, "room@hermex.test", reqID)
	if err != nil || !handled {
		t.Fatalf("AutoProcess = (%v, %v), want (true, nil)", handled, err)
	}
	if spans := bookedOccurrences(t, st, "series-partial-1"); len(spans) != 3 {
		t.Fatalf("booked occurrences = %d (%+v), want 3", len(spans), spans)
	}
	reqW1 := &oxcmail.Message{Props: mapi.PropertyValues{
		{Tag: tags.uid, Value: "other-w1"},
		{Tag: tags.start, Value: mapi.UnixToNTTime(time.Date(2026, 3, 16, 8, 0, 0, 0, time.UTC))},
		{Tag: tags.end, Value: mapi.UnixToNTTime(time.Date(2026, 3, 16, 9, 0, 0, 0, time.UTC))},
	}}
	if busyW1, err := hasConflict(st, reqW1, tags); err != nil || !busyW1 {
		t.Fatalf("accepted week 1 should block overlapping requests: busy=%v err=%v", busyW1, err)
	}
	raw := organizerInboxRaw(t, accounts)
	if !strings.Contains(raw, "Partially accepted") || !strings.Contains(raw, "2026-03-30") {
		t.Fatalf("reply missing partial acceptance summary:\n%s", raw)
	}
}

// TestSeriesPartialAcceptThresholdsDeclineWholeSeries verifies both instance
// count and percentage caps fall back to full decline when exceeded.
func TestSeriesPartialAcceptThresholdsDeclineWholeSeries(t *testing.T) {
	cases := []struct {
		name string
		cfg  objectstore.MeetingConfig
	}{
		{
			name: "instance cap",
			cfg: objectstore.MeetingConfig{
				AutoAccept: true, DeclineConflict: true, AllowPartialSeriesAccept: true,
				MaxConflictInstances: 1,
			},
		},
		{
			name: "percent cap",
			cfg: objectstore.MeetingConfig{
				AutoAccept: true, DeclineConflict: true, AllowPartialSeriesAccept: true,
				MaxConflictPercent: 25,
			},
		},
	}
	for i := range cases {
		tc := cases[i]
		t.Run(tc.name, func(t *testing.T) {
			st, tags, accounts := apSetup(t, tc.cfg)
			seedAppointment(t, st, tags, "blk-1",
				time.Date(2026, 3, 23, 8, 0, 0, 0, time.UTC),
				time.Date(2026, 3, 23, 9, 0, 0, 0, time.UTC),
				busyBusy,
			)
			seedAppointment(t, st, tags, "blk-2",
				time.Date(2026, 3, 30, 7, 0, 0, 0, time.UTC),
				time.Date(2026, 3, 30, 8, 0, 0, 0, time.UTC),
				busyBusy,
			)
			reqID := seedRecurringRequest(t, st, weeklyRoomSeriesICS("series-cap-1", 4))
			handled, err := AutoProcess(st, accounts, nil, "room@hermex.test", reqID)
			if err != nil || !handled {
				t.Fatalf("AutoProcess = (%v, %v)", handled, err)
			}
			rtags, err := ResolveTags(st)
			if err != nil {
				t.Fatal(err)
			}
			respPV, err := st.GetMessageProperties(reqID, rtags.Resp)
			if err != nil || longVal(respPV, rtags.Resp) != ResponseDeclined {
				t.Fatalf("expected full decline when cap exceeded, got %d (err %v)", longVal(respPV, rtags.Resp), err)
			}
		})
	}
}
