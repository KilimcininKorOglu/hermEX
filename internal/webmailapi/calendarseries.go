package webmailapi

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"hermex/internal/objectstore"
	"hermex/internal/oxcical"
)

// decodeEvent reads an event create or update body, answering 400 and reporting
// false when it does not decode or carries a recurrence rule that is not one.
func decodeEvent(w http.ResponseWriter, r *http.Request) (eventJSON, bool) {
	var in eventJSON
	if err := decodeJSON(r, &in); err != nil || (in.Recurrence != "" && !validRRule(in.Recurrence)) || !validBusyStatus(in.BusyStatus) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return eventJSON{}, false
	}
	return in, true
}

// validBusyStatus reports whether an event's busy status is one PidLidBusyStatus
// defines: absent, or 0 (free) through 4 (working elsewhere), the values MS-ASCAL
// BusyStatus and the EWS LegacyFreeBusyType carry too. Any other number is a
// status no reader can name.
func validBusyStatus(v *int) bool {
	return v == nil || (*v >= 0 && *v <= 4)
}

// validRRule reports whether s is an RRULE value that can be written on its own
// content line: it parses, and it holds only the characters a rule is spelled in,
// so no line break or parameter can ride along into the stored calendar.
func validRRule(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if !isRRuleChar(c) {
			return false
		}
	}
	rec, ok := oxcical.ParseRRule(s)
	if !ok {
		return false
	}
	if rec.RScale != "" {
		_, supported := oxcical.CanonicalRScale(rec.RScale)
		return supported
	}
	return true
}

// isRRuleChar reports whether c belongs to the RRULE value alphabet.
func isRRuleChar(c rune) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || strings.ContainsRune("=;,+-", c)
}

// eventLocation is the zone a timed event's wall clock is written in, or nil for
// an all-day event and for a zone name that does not resolve, both written as
// they are today.
func eventLocation(e eventJSON) *time.Location {
	if e.AllDay {
		return nil
	}
	return oxcical.ZoneByID(e.Timezone)
}

// vTimezoneLines returns the normalized VTIMEZONE a TZID in the event needs
// (RFC 5545 section 3.6.5), describing the zone across the event's year span.
func vTimezoneLines(loc *time.Location, start string) []string {
	if loc == nil {
		return nil
	}
	t, err := time.Parse(time.RFC3339, start)
	if err != nil {
		return nil
	}
	y := t.In(loc).Year()
	return oxcical.VTimezoneNormalized(loc, y, y+1)
}

func exDateLines(exDates []string, allDay bool, loc *time.Location) []string {
	if len(exDates) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(exDates))
	var out []string
	for i := range exDates {
		raw := strings.TrimSpace(exDates[i])
		if raw == "" {
			continue
		}
		line := formatSingleExDateLine(raw, allDay, loc)
		if line != "" && !seen[line] {
			seen[line] = true
			out = append(out, line)
		}
	}
	return out
}

func formatSingleExDateLine(raw string, allDay bool, loc *time.Location) string {
	if allDay {
		if len(raw) >= 10 {
			if t, err := time.Parse("2006-01-02", raw[:10]); err == nil {
				return "EXDATE;VALUE=DATE:" + t.Format("20060102")
			}
		}
		return ""
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return ""
	}
	if loc != nil {
		return "EXDATE;TZID=" + loc.String() + ":" + t.In(loc).Format("20060102T150405")
	}
	return "EXDATE:" + t.UTC().Format("20060102T150405Z")
}

func icalExDates(ics []byte) []string {
	inEvent := false
	var out []string
	for line := range strings.SplitSeq(string(ics), "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.EqualFold(line, "BEGIN:VEVENT") {
			inEvent = true
			continue
		}
		if !inEvent {
			continue
		}
		if strings.EqualFold(line, "END:VEVENT") {
			break
		}
		key, val, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		base, params := key, ""
		if semi := strings.IndexByte(key, ';'); semi >= 0 {
			base, params = key[:semi], key[semi:]
		}
		if !strings.EqualFold(base, "EXDATE") {
			continue
		}
		for item := range strings.SplitSeq(val, ",") {
			if parsed := fromICalTimeIn(item, params); parsed.value != "" {
				out = append(out, parsed.value)
			}
		}
	}
	return out
}

// icalTimeIn renders a DTSTART or DTEND value after its property name: the wall
// clock in loc with its TZID when there is a zone, else toICalTime's UTC or date
// form. loc.String() is a tzdata name, so it cannot carry a parameter delimiter.
func icalTimeIn(v string, allDay bool, loc *time.Location) string {
	if loc == nil {
		return toICalTime(v, allDay)
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return toICalTime(v, allDay)
	}
	return ";TZID=" + loc.String() + ":" + t.In(loc).Format("20060102T150405")
}

// icalSpan fills the event's start and end from DTSTART and DTEND, reading a
// value with a TZID in that zone and reporting the zone as the event's timezone.
func icalSpan(ics []byte, e *eventJSON) {
	if l := icalProp(ics, "DTSTART"); l.value != "" {
		start := fromICalTimeIn(l.value, l.params)
		e.Start, e.AllDay = start.value, start.allDay
		if start.zone != "" {
			e.Timezone = start.zone
		}
	}
	// The event's day kind and zone come from DTSTART; DTEND gives the end
	// instant only.
	if l := icalProp(ics, "DTEND"); l.value != "" {
		e.End = fromICalTimeIn(l.value, l.params).value
	}
}

// icalTime is one iCalendar date or date-time read back: the value as the SPA
// takes it, whether it is a whole day, and the IANA zone it was written in.
type icalTime struct {
	value  string
	allDay bool
	zone   string
}

// fromICalTimeIn is fromICalTime for a value whose parameters may name a zone: a
// wall-clock value with a resolvable TZID is read in that zone and returned as a
// UTC instant together with the zone's IANA name.
func fromICalTimeIn(v, params string) icalTime {
	loc := oxcical.ZoneByID(icalParam(params, "TZID"))
	v = strings.TrimSpace(v)
	if loc == nil || strings.HasSuffix(v, "Z") {
		s, allDay := fromICalTime(v)
		return icalTime{value: s, allDay: allDay}
	}
	t, err := time.ParseInLocation("20060102T150405", v, loc)
	if err != nil {
		s, allDay := fromICalTime(v)
		return icalTime{value: s, allDay: allDay}
	}
	return icalTime{value: t.UTC().Format(time.RFC3339), zone: loc.String()}
}

// icalParam returns one parameter's value from a property key's parameter part
// (";TZID=Europe/Berlin;VALUE=DATE-TIME"), with any quotes removed.
func icalParam(params, name string) string {
	for part := range strings.SplitSeq(params, ";") {
		k, v, ok := strings.Cut(part, "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), name) {
			return strings.Trim(v, `"`)
		}
	}
	return ""
}

// expandedRows turns a series into one row per instance in [start, end), each
// carrying the instance's span and generated instant and the series' own first
// span. An instance its organizer cancelled is listed too, marked cancelled, so
// the user sees what was called off until they remove it. A single event is
// returned as it is.
func expandedRows(e eventJSON, ics []byte, start, end time.Time) []eventJSON {
	insts, ok := oxcical.InstancesIn(ics, start, end)
	if !ok {
		return []eventJSON{e}
	}
	cancelled := oxcical.CancelledInstancesIn(ics, start, end)
	out := make([]eventJSON, 0, len(insts)+len(cancelled))
	for _, in := range insts {
		out = append(out, instanceRow(e, in))
	}
	for _, in := range cancelled {
		row := instanceRow(e, in)
		row.Canceled = true
		out = append(out, row)
	}
	slices.SortFunc(out, func(a, b eventJSON) int { return strings.Compare(a.Start, b.Start) })
	return out
}

// instanceRow is the row for one instance of the series e describes.
func instanceRow(e eventJSON, in oxcical.Instance) eventJSON {
	row := e
	row.SeriesStart, row.SeriesEnd = e.Start, e.End
	row.Start, row.End = spanText(in.Start, e.AllDay), spanText(in.End, e.AllDay)
	row.Occurrence = in.At.UTC().Format(time.RFC3339)
	return row
}

// spanText renders an instance boundary the way the event's own start is
// written: a date for an all-day event, a UTC RFC 3339 instant otherwise.
func spanText(t time.Time, allDay bool) string {
	if allDay {
		return t.UTC().Format("2006-01-02")
	}
	return t.UTC().Format(time.RFC3339)
}

// mergeFolderObjects appends the objects of b that a does not already hold.
func mergeFolderObjects(a, b []objectstore.FolderObject) []objectstore.FolderObject {
	seen := make(map[int64]bool, len(a))
	for _, o := range a {
		seen[o.ID] = true
	}
	for _, o := range b {
		if !seen[o.ID] {
			seen[o.ID] = true
			a = append(a, o)
		}
	}
	return a
}
