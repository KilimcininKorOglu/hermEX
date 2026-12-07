package oxcical

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestParseCalendarStreamMultiEventAndRecurrence(t *testing.T) {
	raw := strings.Join([]string{
		"BEGIN:VCALENDAR",
		"VERSION:2.0",
		"NAME:Engineering Team",
		"REFRESH-INTERVAL;VALUE=DURATION:PT15M",
		"COLOR:#2563eb",
		"BEGIN:VTIMEZONE",
		"TZID:Europe/Istanbul",
		"BEGIN:STANDARD",
		"DTSTART:19700101T000000",
		"TZOFFSETFROM:+0300",
		"TZOFFSETTO:+0300",
		"END:STANDARD",
		"END:VTIMEZONE",
		"BEGIN:VEVENT",
		"UID:series-1",
		"SEQUENCE:2",
		"DTSTAMP:20260401T080000Z",
		"DTSTART;TZID=Europe/Istanbul:20260406T090000",
		"DTEND;TZID=Europe/Istanbul:20260406T100000",
		"RRULE:FREQ=WEEKLY;COUNT=3",
		"SUMMARY:Weekly Sync",
		"LOCATION:Room A",
		"END:VEVENT",
		"BEGIN:VEVENT",
		"UID:series-1",
		"SEQUENCE:3",
		"DTSTAMP:20260402T090000Z",
		"RECURRENCE-ID;TZID=Europe/Istanbul:20260413T090000",
		"DTSTART;TZID=Europe/Istanbul:20260413T110000",
		"DTEND;TZID=Europe/Istanbul:20260413T120000",
		"SUMMARY:Moved Weekly Sync",
		"END:VEVENT",
		"BEGIN:VEVENT",
		"UID:private-1",
		"DTSTART:20260407T140000Z",
		"DTEND:20260407T150000Z",
		"CLASS:PRIVATE",
		"SUMMARY:Doctor Visit",
		"LOCATION:Clinic",
		"END:VEVENT",
		"END:VCALENDAR",
	}, "\r\n") + "\r\n"

	stream, err := ParseCalendarStream([]byte(raw))
	if err != nil {
		t.Fatalf("ParseCalendarStream: %v", err)
	}
	if stream.Meta.Name != "Engineering Team" || stream.Meta.RefreshIntervalSec != 900 || stream.Meta.Color != "#2563eb" {
		t.Fatalf("unexpected stream meta: %+v", stream.Meta)
	}
	if len(stream.Series) != 2 {
		t.Fatalf("expected 2 UID series, got %d", len(stream.Series))
	}
	if stream.Series[0].Sequence != 3 {
		t.Fatalf("expected max sequence 3 across overrides, got %d", stream.Series[0].Sequence)
	}

	occs := stream.ExpandInstances(
		time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2026, 4, 30, 0, 0, 0, 0, time.UTC),
	)
	assertExpandedStreamOccurrences(t, occs)
}

func assertExpandedStreamOccurrences(t *testing.T, occs []StreamOccurrence) {
	t.Helper()
	if len(occs) != 4 {
		t.Fatalf("expected 4 occurrences (3 series + 1 single), got %d", len(occs))
	}
	if occs[3].Summary != "" || occs[3].Location != "" || !occs[3].IsPrivate {
		t.Fatalf("private event leaked fields: %+v", occs[3])
	}
}

func TestParseCalendarStreamLimitAndExportDedup(t *testing.T) {
	var b strings.Builder
	b.WriteString("BEGIN:VCALENDAR\r\nVERSION:2.0\r\n")
	for i := range MaxStreamEvents + 1 {
		b.WriteString("BEGIN:VEVENT\r\n")
		fmt.Fprintf(&b, "UID:ev-%d\r\n", i)
		b.WriteString("DTSTART:20260401T100000Z\r\nDTEND:20260401T110000Z\r\nSUMMARY:X\r\nEND:VEVENT\r\n")
	}
	b.WriteString("END:VCALENDAR\r\n")
	if st, err := ParseCalendarStream([]byte(b.String())); err == nil || st != nil {
		t.Fatal("expected event cap error")
	}

	ev1 := []byte(strings.Join([]string{
		"BEGIN:VCALENDAR", "VERSION:2.0",
		"BEGIN:VTIMEZONE", "TZID:Europe/Berlin", "END:VTIMEZONE",
		"BEGIN:VEVENT", "UID:a1", "DTSTART:20260401T100000Z", "DTEND:20260401T110000Z", "END:VEVENT",
		"END:VCALENDAR",
	}, "\r\n") + "\r\n")
	ev2 := []byte(strings.Join([]string{
		"BEGIN:VCALENDAR", "VERSION:2.0",
		"BEGIN:VTIMEZONE", "TZID:Europe/Berlin", "END:VTIMEZONE",
		"BEGIN:VEVENT", "UID:a2", "DTSTART:20260402T100000Z", "DTEND:20260402T110000Z", "END:VEVENT",
		"END:VCALENDAR",
	}, "\r\n") + "\r\n")

	merged, err := ExportCalendar("Team Feed", [][]byte{ev1, ev2})
	if err != nil {
		t.Fatalf("ExportCalendar: %v", err)
	}
	text := string(merged)
	if strings.Count(text, "BEGIN:VTIMEZONE") != 1 {
		t.Fatalf("expected deduplicated VTIMEZONE, got:\n%s", text)
	}
	if strings.Count(text, "BEGIN:VEVENT") != 2 || !strings.Contains(text, "NAME:Team Feed") {
		t.Fatalf("unexpected exported calendar:\n%s", text)
	}
}
