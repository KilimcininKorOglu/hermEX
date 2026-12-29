package holidays

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"hermex/internal/oxcical"
)

const icalProdID = "-//hermEX//Public Holidays//EN"

// FormatICS serializes a full read-only public holiday pack as RFC 5545 iCalendar.
// Every event uses TRANSP:TRANSPARENT so public holidays do not block free/busy.
func FormatICS(pack Pack, events []Event) []byte {
	var out []byte
	out = appendCalendarHeader(out, pack)
	stamp := formatDTStamp(pack.UpdatedAt)
	for i := range events {
		out = appendVEvent(out, events[i], stamp)
	}
	return append(out, "END:VCALENDAR\r\n"...)
}

// FormatSingleEventICS serializes one holiday event inside a VCALENDAR wrapper.
func FormatSingleEventICS(pack Pack, ev Event) []byte {
	var out []byte
	out = appendCalendarHeader(out, pack)
	out = appendVEvent(out, ev, formatDTStamp(pack.UpdatedAt))
	return append(out, "END:VCALENDAR\r\n"...)
}

func appendCalendarHeader(out []byte, pack Pack) []byte {
	tz := strings.TrimSpace(pack.Timezone)
	if tz == "" {
		tz = "UTC"
	}
	out = appendFoldedLine(out, "BEGIN:VCALENDAR")
	out = appendFoldedLine(out, "VERSION:2.0")
	out = appendFoldedLine(out, "PRODID:"+icalProdID)
	out = appendFoldedLine(out, "CALSCALE:GREGORIAN")
	out = appendFoldedLine(out, "METHOD:PUBLISH")
	out = appendFoldedLine(out, "X-WR-CALNAME:"+escapeICalText(pack.Name))
	out = appendFoldedLine(out, "X-WR-TIMEZONE:"+escapeICalText(tz))
	return appendFoldedLine(out, "X-WR-CALDESC:"+escapeICalText("Public holiday calendar ("+pack.Code+")"))
}

func appendVEvent(out []byte, ev Event, stamp string) []byte {
	startCompact := strings.ReplaceAll(ev.StartDate, "-", "")
	endCompact := strings.ReplaceAll(ev.EndDate, "-", "")
	if len(endCompact) != 8 {
		endCompact = nextDayCompact(ev.StartDate)
	}
	out = appendFoldedLine(out, "BEGIN:VEVENT")
	out = appendFoldedLine(out, "UID:"+escapeICalText(ev.UID))
	out = appendFoldedLine(out, "DTSTAMP:"+stamp)
	out = appendFoldedLine(out, "DTSTART;VALUE=DATE:"+startCompact)
	out = appendFoldedLine(out, "DTEND;VALUE=DATE:"+endCompact)
	out = appendFoldedLine(out, "SUMMARY:"+escapeICalText(ev.Summary))
	if strings.TrimSpace(ev.Description) != "" {
		out = appendFoldedLine(out, "DESCRIPTION:"+escapeICalText(ev.Description))
	}
	out = appendFoldedLine(out, "CATEGORIES:"+escapeICalText(NormalizeHolidayType(ev.HolidayType)))
	out = appendFoldedLine(out, "CLASS:PUBLIC")
	out = appendFoldedLine(out, "STATUS:CONFIRMED")
	out = appendFoldedLine(out, "TRANSP:TRANSPARENT")
	return appendFoldedLine(out, "END:VEVENT")
}

func nextDayCompact(startDate string) string {
	t, err := ParseDate(startDate)
	if err != nil {
		return strings.ReplaceAll(startDate, "-", "")
	}
	return t.AddDate(0, 0, 1).Format("20060102")
}

func formatDTStamp(unixSec int64) string {
	if unixSec <= 0 {
		return "20250101T000000Z"
	}
	return time.Unix(unixSec, 0).UTC().Format("20060102T150405Z")
}

func escapeICalText(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, "\r\n", `\n`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	s = strings.ReplaceAll(s, "\r", `\n`)
	s = strings.ReplaceAll(s, ";", `\;`)
	s = strings.ReplaceAll(s, ",", `\,`)
	return s
}

// appendFoldedLine appends an RFC 5545 §3.1 content line folded at 75 octets on UTF-8 boundaries.
func appendFoldedLine(out []byte, line string) []byte {
	const limit = 75
	if len(line) <= limit {
		out = append(out, line...)
		return append(out, "\r\n"...)
	}
	written := 0
	first := true
	for written < len(line) {
		budget := limit
		if !first {
			out = append(out, ' ')
			budget = limit - 1
		}
		end := utf8ChunkEnd(line, written, budget)
		out = append(out, line[written:end]...)
		out = append(out, "\r\n"...)
		written = end
		first = false
	}
	return out
}

func utf8ChunkEnd(s string, start, maxBytes int) int {
	end := start + maxBytes
	if end >= len(s) {
		return len(s)
	}
	// Back up past UTF-8 continuation bytes (10xxxxxx) so runes are never split.
	for end > start && (s[end]&0xC0) == 0x80 {
		end--
	}
	if end == start {
		return start + maxBytes
	}
	return end
}

// ParseICS parses a bounded custom public holiday .ics upload using oxcical.
// Recurring series are expanded across BuiltinStartYear..BuiltinEndYear so
// every stored row has deterministic start/end dates for CalDAV filtering.
func ParseICS(code string, raw []byte) ([]Event, error) {
	normCode, err := NormalizeCode(code)
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxImportBytes {
		return nil, ErrTooLarge
	}
	stream, err := oxcical.ParseCalendarStream(raw)
	if err != nil {
		return nil, fmt.Errorf("holidays: invalid iCalendar stream: %w", err)
	}
	winStart := time.Date(BuiltinStartYear, time.January, 1, 0, 0, 0, 0, time.UTC)
	winEnd := time.Date(BuiltinEndYear+1, time.January, 1, 0, 0, 0, 0, time.UTC)
	events := expandStreamEvents(normCode, stream, winStart, winEnd)
	if len(events) == 0 {
		return nil, ErrEmptyICS
	}
	sortEvents(events)
	return events, nil
}

func expandStreamEvents(code string, stream *oxcical.CalendarStream, winStart, winEnd time.Time) []Event {
	seen := make(map[string]bool)
	occs := stream.ExpandInstances(winStart, winEnd)
	out := make([]Event, 0, len(occs))
	if len(occs) == 0 {
		for i := range stream.Series {
			s := stream.Series[i]
			out = appendParsedEvent(out, seen, code, s.UID, s.Summary, "", s.Start, s.End, s.AllDay)
			if len(out) >= MaxImportEvents {
				break
			}
		}
		return out
	}
	for i := range occs {
		occ := occs[i]
		out = appendParsedEvent(out, seen, code, occ.UID, occ.Summary, occ.Description, occ.Start, occ.End, occ.AllDay)
		if len(out) >= MaxImportEvents {
			break
		}
	}
	return out
}

func appendParsedEvent(out []Event, seen map[string]bool, code, rawUID, summary, desc string, start, end time.Time, allDay bool) []Event {
	sum := strings.TrimSpace(summary)
	if sum == "" || start.IsZero() {
		return out
	}
	startDay := start.UTC().Format("2006-01-02")
	endDay := computeExclusiveEnd(start, end, allDay)
	uid := buildImportedUID(code, rawUID, startDay, sum, seen)
	if seen[uid] {
		return out
	}
	seen[uid] = true
	return append(out, Event{
		PackCode:    code,
		UID:         truncate(uid, 191),
		Summary:     truncate(sum, 255),
		Description: truncate(strings.TrimSpace(desc), 1024),
		StartDate:   startDay,
		EndDate:     endDay,
		HolidayType: TypeNational,
	})
}

func computeExclusiveEnd(start, end time.Time, allDay bool) string {
	sDay := time.Date(start.UTC().Year(), start.UTC().Month(), start.UTC().Day(), 0, 0, 0, 0, time.UTC)
	if end.IsZero() || !end.After(start) {
		return sDay.AddDate(0, 0, 1).Format("2006-01-02")
	}
	eDay := time.Date(end.UTC().Year(), end.UTC().Month(), end.UTC().Day(), 0, 0, 0, 0, time.UTC)
	if allDay && eDay.After(sDay) {
		return eDay.Format("2006-01-02")
	}
	if eDay.After(sDay) {
		return eDay.AddDate(0, 0, 1).Format("2006-01-02")
	}
	return sDay.AddDate(0, 0, 1).Format("2006-01-02")
}

func buildImportedUID(code, rawUID, startDay, sum string, seen map[string]bool) string {
	base := strings.TrimSpace(rawUID)
	if base == "" {
		base = fmt.Sprintf("custom-%s-%s-%s@hermex", strings.ToLower(code), strings.ReplaceAll(startDay, "-", ""), slugify(sum))
	}
	candidate := base
	if seen[candidate] {
		candidate = fmt.Sprintf("%s-%s", strings.TrimSuffix(base, "@hermex"), strings.ReplaceAll(startDay, "-", ""))
	}
	return candidate
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}

func sortEvents(events []Event) {
	sort.Slice(events, func(i, j int) bool {
		if events[i].StartDate != events[j].StartDate {
			return events[i].StartDate < events[j].StartDate
		}
		return events[i].UID < events[j].UID
	})
}
