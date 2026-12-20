package oxcical

import (
	"strings"
	"testing"
	"time"
)

func TestCanonicalZoneID(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"W. Europe Standard Time", "Europe/Berlin", true},
		{"Turkey Standard Time", "Europe/Istanbul", true},
		{"/mozilla.org/20050126_1/Europe/Berlin", "Europe/Berlin", true},
		{"/freeassociation.sourceforge.net/Tzfile/America/New_York", "America/New_York", true},
		{"/citadel.org/20230101_1/Europe/London", "Europe/London", true},
		{"US/Eastern", "America/New_York", true},
		{"Europe/Kiev", "Europe/Kyiv", true},
		{"Asia/Calcutta", "Asia/Kolkata", true},
		{"Europe/Constantinople", "Europe/Istanbul", true},
		{"Etc/UTC", "UTC", true},
		{"", "", false},
		{"Local", "", false},
		{"Mars/Olympus", "", false},
	}
	for i := range cases {
		tc := cases[i]
		got, ok := CanonicalZoneID(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Errorf("CanonicalZoneID(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestNormalizeCalendarTimezonesAndStrip(t *testing.T) {
	raw := strings.Join([]string{
		"BEGIN:VCALENDAR",
		"VERSION:2.0",
		"PRODID:-//Test//Test//EN",
		"X-WR-TIMEZONE:US/Eastern",
		"BEGIN:VTIMEZONE",
		"TZID:/mozilla.org/20050126_1/America/New_York",
		"BEGIN:STANDARD",
		"DTSTART:19701101T020000",
		"TZOFFSETFROM:-0400",
		"TZOFFSETTO:-0500",
		"END:STANDARD",
		"END:VTIMEZONE",
		"BEGIN:VEVENT",
		"UID:tz-norm-1",
		"DTSTAMP:20260301T080000Z",
		"DTSTART;TZID=/mozilla.org/20050126_1/America/New_York:20260302T090000",
		"DTEND;TZID=/mozilla.org/20050126_1/America/New_York:20260302T100000",
		"RRULE:FREQ=WEEKLY;COUNT=5",
		"SUMMARY:Global Sync",
		"END:VEVENT",
		"END:VCALENDAR",
		"",
	}, "\r\n")

	norm := string(NormalizeCalendarTimezones([]byte(raw)))
	for _, want := range []string{
		"X-WR-TIMEZONE:America/New_York",
		"TZID:America/New_York",
		"X-LIC-LOCATION:America/New_York",
		"TZNAME:EDT",
		"TZNAME:EST",
		"DTSTART;TZID=America/New_York:20260302T090000",
	} {
		if !strings.Contains(norm, want) {
			t.Errorf("normalized calendar missing %q:\n%s", want, norm)
		}
	}
	if strings.Contains(norm, "/mozilla.org/") {
		t.Errorf("vendor prefix survived normalization:\n%s", norm)
	}

	stripped := string(StripStandardVTimezones([]byte(norm)))
	if strings.Contains(stripped, "BEGIN:VTIMEZONE") {
		t.Errorf("standard VTIMEZONE was not stripped:\n%s", stripped)
	}
	if !strings.Contains(stripped, "DTSTART;TZID=America/New_York:20260302T090000") {
		t.Errorf("event lost TZID during strip:\n%s", stripped)
	}
}

func TestNormalizePreservesUnknownCustomTimezone(t *testing.T) {
	raw := strings.Join([]string{
		"BEGIN:VCALENDAR",
		"VERSION:2.0",
		"BEGIN:VTIMEZONE",
		"TZID:Custom/Olympus",
		"BEGIN:STANDARD",
		"DTSTART:19700101T000000",
		"TZOFFSETFROM:+0400",
		"TZOFFSETTO:+0400",
		"END:STANDARD",
		"END:VTIMEZONE",
		"BEGIN:VEVENT",
		"UID:custom-1",
		"DTSTART;TZID=Custom/Olympus:20260302T090000",
		"DTEND;TZID=Custom/Olympus:20260302T100000",
		"END:VEVENT",
		"END:VCALENDAR",
		"",
	}, "\r\n")
	norm := string(NormalizeCalendarTimezones([]byte(raw)))
	if !strings.Contains(norm, "TZID:Custom/Olympus") {
		t.Fatalf("unknown custom VTIMEZONE was dropped:\n%s", norm)
	}
	stripped := string(StripStandardVTimezones([]byte(norm)))
	if !strings.Contains(stripped, "TZID:Custom/Olympus") {
		t.Fatalf("unknown custom VTIMEZONE was stripped:\n%s", stripped)
	}
}

func TestExdateListAcrossDSTInlineVTimezone(t *testing.T) {
	raw := strings.Join([]string{
		"BEGIN:VCALENDAR",
		"VERSION:2.0",
		"BEGIN:VTIMEZONE",
		"TZID:Custom/EuroLike",
		"BEGIN:DAYLIGHT",
		"DTSTART:20260329T020000",
		"RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU",
		"TZOFFSETFROM:+0100",
		"TZOFFSETTO:+0200",
		"END:DAYLIGHT",
		"BEGIN:STANDARD",
		"DTSTART:20261025T030000",
		"RRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU",
		"TZOFFSETFROM:+0200",
		"TZOFFSETTO:+0100",
		"END:STANDARD",
		"END:VTIMEZONE",
		"BEGIN:VEVENT",
		"UID:dst-exdate-1",
		"DTSTART;TZID=Custom/EuroLike:20260323T090000",
		"DTEND;TZID=Custom/EuroLike:20260323T100000",
		"RRULE:FREQ=WEEKLY;COUNT=3",
		"EXDATE;TZID=Custom/EuroLike:20260323T090000,20260330T090000",
		"END:VEVENT",
		"END:VCALENDAR",
		"",
	}, "\r\n")
	start := time.Date(2026, 3, 22, 0, 0, 0, 0, time.UTC)
	end := time.Date(2026, 4, 15, 0, 0, 0, 0, time.UTC)
	spans, ok := OccurrencesIn([]byte(raw), start, end)
	if !ok {
		t.Fatal("expected recurring series")
	}
	if len(spans) != 1 {
		t.Fatalf("got %d spans %+v, want only 2026-04-06T07:00Z", len(spans), spans)
	}
	want := time.Date(2026, 4, 6, 7, 0, 0, 0, time.UTC)
	if !spans[0].Start.Equal(want) {
		t.Fatalf("remaining span start = %s, want %s", spans[0].Start.UTC(), want)
	}
}

func TestCancelOccurrencesAddsDeduplicatedExdates(t *testing.T) {
	raw := strings.Join([]string{
		"BEGIN:VCALENDAR",
		"VERSION:2.0",
		"BEGIN:VEVENT",
		"UID:cancel-multi-1",
		"DTSTART;TZID=Europe/Berlin:20260316T090000",
		"DTEND;TZID=Europe/Berlin:20260316T100000",
		"RRULE:FREQ=WEEKLY;COUNT=4",
		"END:VEVENT",
		"END:VCALENDAR",
		"",
	}, "\r\n")
	w2 := time.Date(2026, 3, 23, 8, 0, 0, 0, time.UTC)
	w4 := time.Date(2026, 4, 6, 7, 0, 0, 0, time.UTC)
	out, ok := CancelOccurrences([]byte(raw), []time.Time{w2, w4, w2})
	if !ok {
		t.Fatal("CancelOccurrences returned ok=false")
	}
	spans, rec := OccurrencesIn(out, time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC))
	if !rec || len(spans) != 2 {
		t.Fatalf("got %d occurrences (%+v), want 2", len(spans), spans)
	}
	if strings.Count(string(out), "EXDATE") != 2 {
		t.Fatalf("expected deduplicated 2 EXDATE lines:\n%s", string(out))
	}
}

func TestValidateCalendarTimezone(t *testing.T) {
	valid := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VTIMEZONE\r\nTZID:W. Europe Standard Time\r\nBEGIN:STANDARD\r\nDTSTART:19701025T030000\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\nEND:VCALENDAR\r\n"
	norm, tzid, err := ValidateCalendarTimezone([]byte(valid))
	if err != nil {
		t.Fatalf("ValidateCalendarTimezone valid failed: %v", err)
	}
	if tzid != "Europe/Berlin" || !strings.Contains(string(norm), "TZID:Europe/Berlin") {
		t.Fatalf("got tzid=%q norm=%s", tzid, string(norm))
	}
	bad := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:bad\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	if _, _, err := ValidateCalendarTimezone([]byte(bad)); err == nil {
		t.Fatal("expected error for VCALENDAR containing VEVENT")
	}
}

func TestPreviewMultiTimezoneDSTDetectsMarchGap(t *testing.T) {
	raw := strings.Join([]string{
		"BEGIN:VCALENDAR",
		"VERSION:2.0",
		"BEGIN:VEVENT",
		"UID:dst-preview-1",
		"DTSTART;TZID=Europe/Berlin:20260302T150000",
		"DTEND;TZID=Europe/Berlin:20260302T160000",
		"RRULE:FREQ=WEEKLY;COUNT=5",
		"END:VEVENT",
		"END:VCALENDAR",
		"",
	}, "\r\n")
	preview := PreviewMultiTimezoneDST(
		[]byte(raw),
		[]TimezonePreviewParticipant{
			{Email: "berlin@hermex.test", Timezone: "Europe/Berlin"},
			{Email: "ny@hermex.test", Timezone: "America/New_York"},
			{Email: "ist@hermex.test", Timezone: "Europe/Istanbul"},
		},
		"Europe/Berlin",
		time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2026, 4, 15, 0, 0, 0, 0, time.UTC),
		10,
	)
	if len(preview.Occurrences) != 5 {
		t.Fatalf("got %d occurrences, want 5", len(preview.Occurrences))
	}
	if preview.DSTShifts == 0 {
		t.Fatalf("expected DST shifts in March gap: %+v", preview)
	}
	// Week 2 (2026-03-09): US entered EDT (UTC-4), EU is still CET (UTC+1) -> NY moves 09:00 -> 10:00 (+60m).
	w2 := preview.Occurrences[1]
	if !w2.HasDSTShift || w2.Participants[1].ShiftMinutes != 60 {
		t.Fatalf("week 2 NY shift = %+v, want HasDSTShift=true and +60m", w2.Participants[1])
	}
	// Week 5 (2026-03-30): EU entered CEST (UTC+2) -> Berlin 15:00 stays 0, Istanbul moves 17:00 -> 16:00 (-60m).
	w5 := preview.Occurrences[4]
	if w5.Participants[0].ShiftMinutes != 0 || w5.Participants[2].ShiftMinutes != -60 {
		t.Fatalf("week 5 Berlin/Istanbul shifts = %+v / %+v, want 0 / -60", w5.Participants[0], w5.Participants[2])
	}
}
