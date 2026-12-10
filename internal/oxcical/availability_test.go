package oxcical

import (
	"strings"
	"testing"
	"time"

	"hermex/internal/oxcfg"
)

func TestValidateAvailabilityCases(t *testing.T) {
	valid := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\nBEGIN:VAVAILABILITY\r\nUID:av1\r\nDTSTAMP:20260101T000000Z\r\nBUSYTYPE:BUSY-UNAVAILABLE\r\nBEGIN:AVAILABLE\r\nUID:s1\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260105T090000Z\r\nDTEND:20260105T170000Z\r\nRRULE:FREQ=WEEKLY;BYDAY=MO,TU,WE,TH,FR\r\nEND:AVAILABLE\r\nEND:VAVAILABILITY\r\nEND:VCALENDAR\r\n"
	if err := ValidateAvailability(valid); err != nil {
		t.Fatalf("expected valid availability, got %v", err)
	}

	invalid := []struct {
		name string
		raw  string
	}{
		{"empty", ""},
		{"no_vavailability", "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:e1\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260101T090000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"},
		{"bad_busytype", "BEGIN:VCALENDAR\r\nBEGIN:VAVAILABILITY\r\nUID:av1\r\nDTSTAMP:20260101T000000Z\r\nBUSYTYPE:FREE\r\nEND:VAVAILABILITY\r\nEND:VCALENDAR\r\n"},
		{"bad_priority", "BEGIN:VCALENDAR\r\nBEGIN:VAVAILABILITY\r\nUID:av1\r\nDTSTAMP:20260101T000000Z\r\nPRIORITY:11\r\nEND:VAVAILABILITY\r\nEND:VCALENDAR\r\n"},
		{"dtend_and_duration", "BEGIN:VCALENDAR\r\nBEGIN:VAVAILABILITY\r\nUID:av1\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260101T090000Z\r\nDTEND:20260101T100000Z\r\nDURATION:PT1H\r\nEND:VAVAILABILITY\r\nEND:VCALENDAR\r\n"},
		{"date_only_available", "BEGIN:VCALENDAR\r\nBEGIN:VAVAILABILITY\r\nUID:av1\r\nDTSTAMP:20260101T000000Z\r\nBEGIN:AVAILABLE\r\nUID:s1\r\nDTSTAMP:20260101T000000Z\r\nDTSTART;VALUE=DATE:20260105\r\nDURATION:PT8H\r\nEND:AVAILABLE\r\nEND:VAVAILABILITY\r\nEND:VCALENDAR\r\n"},
	}
	for _, tc := range invalid {
		if err := ValidateAvailability(tc.raw); err == nil {
			t.Errorf("%s: expected error, got nil", tc.name)
		}
	}
}

func TestExpandAvailabilityPriorityAndExdate(t *testing.T) {
	// Monday Jan 5 2026: normal available 09:00-17:00 UTC, priority 5 overrides Wed Jan 7 as BUSY all day,
	// and EXDATE removes Tue Jan 6 from the priority-0 weekly slot.
	raw := strings.Join([]string{
		"BEGIN:VCALENDAR",
		"VERSION:2.0",
		"BEGIN:VAVAILABILITY",
		"UID:base",
		"DTSTAMP:20260101T000000Z",
		"PRIORITY:0",
		"BUSYTYPE:BUSY-UNAVAILABLE",
		"BEGIN:AVAILABLE",
		"UID:wk",
		"DTSTAMP:20260101T000000Z",
		"DTSTART:20260105T090000Z",
		"DTEND:20260105T170000Z",
		"RRULE:FREQ=WEEKLY;BYDAY=MO,TU,WE,TH,FR",
		"EXDATE:20260106T090000Z",
		"END:AVAILABLE",
		"END:VAVAILABILITY",
		"BEGIN:VAVAILABILITY",
		"UID:override",
		"DTSTAMP:20260101T000000Z",
		"PRIORITY:5",
		"BUSYTYPE:BUSY",
		"DTSTART:20260107T000000Z",
		"DTEND:20260108T000000Z",
		"END:VAVAILABILITY",
		"END:VCALENDAR",
	}, "\r\n") + "\r\n"

	winStart := time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC)
	winEnd := time.Date(2026, 1, 8, 0, 0, 0, 0, time.UTC)
	spans, err := ExpandAvailability(raw, winStart, winEnd, nil)
	if err != nil {
		t.Fatalf("ExpandAvailability: %v", err)
	}
	assertHasSpan(t, spans, time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC), time.Date(2026, 1, 5, 9, 0, 0, 0, time.UTC), "BUSY-UNAVAILABLE")
	assertNoOverlap(t, spans, time.Date(2026, 1, 5, 10, 0, 0, 0, time.UTC), time.Date(2026, 1, 5, 16, 0, 0, 0, time.UTC))
	// Tue Jan 6 excluded by EXDATE -> whole day BUSY-UNAVAILABLE, until Wed Jan 7 becomes BUSY.
	assertHasSpan(t, spans, time.Date(2026, 1, 5, 17, 0, 0, 0, time.UTC), time.Date(2026, 1, 7, 0, 0, 0, 0, time.UTC), "BUSY-UNAVAILABLE")
	assertHasSpan(t, spans, time.Date(2026, 1, 7, 0, 0, 0, 0, time.UTC), time.Date(2026, 1, 8, 0, 0, 0, 0, time.UTC), "BUSY")
}

func TestWorkHoursRoundTripAndComplexReject(t *testing.T) {
	wh := oxcfg.WorkHours{
		StartMinute: 9 * 60,
		EndMinute:   18 * 60,
		WorkDays:    []time.Weekday{time.Monday, time.Tuesday, time.Wednesday, time.Thursday, time.Friday},
		TimeZone:    oxcfg.WorkHoursTimeZone{Name: "Europe/Istanbul", BiasMinutes: -180, HasBias: true},
	}
	ics := WorkHoursToVAvailability(wh)
	if err := ValidateAvailability(ics); err != nil {
		t.Fatalf("WorkHoursToVAvailability invalid: %v\n%s", err, ics)
	}
	got, ok := VAvailabilityToWorkHours(ics)
	if !ok {
		t.Fatalf("expected simple WorkHours round-trip ok=true, got false:\n%s", ics)
	}
	if got.StartMinute != wh.StartMinute || got.EndMinute != wh.EndMinute || len(got.WorkDays) != 5 {
		t.Fatalf("round-trip mismatch: %+v vs %+v", got, wh)
	}

	// Complex availability with priority/two blocks returns ok=false.
	complexICS := "BEGIN:VCALENDAR\r\nBEGIN:VAVAILABILITY\r\nUID:a\r\nDTSTAMP:20260101T000000Z\r\nPRIORITY:2\r\nDTSTART:20260101T000000Z\r\nDTEND:20260102T000000Z\r\nEND:VAVAILABILITY\r\nEND:VCALENDAR\r\n"
	if _, ok := VAvailabilityToWorkHours(complexICS); ok {
		t.Fatalf("expected ok=false for bounded prioritized availability")
	}
}

func assertHasSpan(t *testing.T, spans []BusySpan, start, end time.Time, fbType string) {
	t.Helper()
	for _, s := range spans {
		if s.Start.Equal(start) && s.End.Equal(end) && s.FBType == fbType {
			return
		}
	}
	t.Fatalf("missing expected span %s %s..%s in %+v", fbType, start, end, spans)
}

func assertNoOverlap(t *testing.T, spans []BusySpan, start, end time.Time) {
	t.Helper()
	for _, s := range spans {
		if s.Start.Before(end) && s.End.After(start) {
			t.Fatalf("unexpected busy overlap with %s..%s: %+v", start, end, s)
		}
	}
}
