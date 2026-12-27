package oxcical

import (
	"slices"
	"strings"
	"time"
)

// ExpandRecurrence expands a recurring VEVENT into its individual instances within
// [rangeStart, rangeEnd), for the CalDAV <C:expand> report (RFC 4791 9.6.5): one
// VEVENT per occurrence with RECURRENCE-ID set, DTSTART/DTEND shifted to the instance,
// and the recurrence rules (RRULE/RDATE/EXDATE) stripped. RDATE instants are
// expanded alongside the RRULE ones, EXDATE instances are skipped, and a
// RECURRENCE-ID override component present in the source replaces the generated
// instance for that occurrence. ok is false when the object defines no recurrence
// set at all (neither RRULE nor RDATE), so the caller serves it unchanged.
func ExpandRecurrence(ical []byte, rangeStart, rangeEnd time.Time) ([]byte, bool) {
	cal, err := parseICal(ical)
	if err != nil {
		return nil, false
	}
	master, overrides := splitSeries(cal)
	s, ok := seriesShape(master)
	if !ok {
		return nil, false
	}
	skip := excludedInstants(master)

	b := &builder{}
	b.add("BEGIN:VCALENDAR")
	b.add("VERSION:2.0")
	b.add("PRODID:-//hermEX//CalDAV//EN")
	writeReferencedVTimezones(b, cal, master, overrides, rangeStart, rangeEnd)
	for _, t := range overlappingInstants(master, s, skip, rangeStart, rangeEnd) {
		if ov, ok := overrides[instantKey(t)]; ok {
			writeComponent(b, ov)
			continue
		}
		writeInstance(b, master, t, t.Add(s.durAt(t)), s.allDay)
	}
	b.add("END:VCALENDAR")
	return b.buf.Bytes(), true
}

// ExpandVTODO expands a recurring VTODO into individual instances within
// [rangeStart, rangeEnd), preserving DUE offset relative to DTSTART when present.
func ExpandVTODO(ical []byte, rangeStart, rangeEnd time.Time) ([]byte, bool) {
	cal, err := parseICal(ical)
	if err != nil {
		return nil, false
	}
	master := masterComponent(cal, "VTODO")
	if master == nil {
		return nil, false
	}
	s, ok := seriesShape(master)
	if !ok {
		return nil, false
	}
	skip := excludedInstants(master)
	dueDur, hasDue := todoDueDuration(master, s.start)
	b := &builder{}
	b.add("BEGIN:VCALENDAR")
	b.add("VERSION:2.0")
	b.add("PRODID:-//hermEX//JMAP//EN")
	writeReferencedVTimezones(b, cal, master, nil, rangeStart, rangeEnd)
	for _, t := range overlappingInstants(master, s, skip, rangeStart, rangeEnd) {
		writeTodoInstance(b, master, t, dueDur, hasDue, s.allDay)
	}
	b.add("END:VCALENDAR")
	return b.buf.Bytes(), true
}

func masterComponent(cal *icomp, kind string) *icomp {
	for _, c := range cal.comps {
		if c.name == kind && c.prop("RECURRENCE-ID") == nil {
			return c
		}
	}
	return nil
}

func todoDueDuration(master *icomp, start time.Time) (time.Duration, bool) {
	dueProp := master.prop("DUE")
	if dueProp == nil {
		return 0, false
	}
	dueTime, _, ok := parseICalTime(dueProp)
	if !ok {
		return 0, false
	}
	return dueTime.Sub(start), true
}

func writeTodoInstance(b *builder, master *icomp, start time.Time, dueDur time.Duration, hasDue, allDay bool) {
	b.add("BEGIN:VTODO")
	b.line("UID", master.propText("UID"))
	b.add("DTSTAMP:" + formatICalUTC(start))
	b.add(dtLine("RECURRENCE-ID", start, allDay))
	b.add(dtLine("DTSTART", start, allDay))
	if hasDue {
		b.add(dtLine("DUE", start.Add(dueDur), allDay))
	}
	for _, name := range []string{"SUMMARY", "DESCRIPTION", "STATUS", "CLASS", "PRIORITY", "PERCENT-COMPLETE"} {
		if l := master.prop(name); l != nil {
			b.add(renderIline(*l))
		}
	}
	b.add("END:VTODO")
}

// writeReferencedVTimezones emits VTIMEZONE blocks for every TZID used by the
// expanded master or overrides so expanded RFC 4791 responses stay self-contained.
func writeReferencedVTimezones(b *builder, cal, master *icomp, overrides map[string]*icomp, rangeStart, rangeEnd time.Time) {
	have := indexVTimezonesByID(cal)
	seen := map[string]bool{}
	emitCompTZ(b, master, have, seen, rangeStart, rangeEnd)
	for _, ov := range overrides {
		emitCompTZ(b, ov, have, seen, rangeStart, rangeEnd)
	}
}

func indexVTimezonesByID(cal *icomp) map[string]*icomp {
	have := map[string]*icomp{}
	for _, c := range cal.comps {
		if c.name == "VTIMEZONE" {
			if id := strings.TrimSpace(c.propText("TZID")); id != "" {
				have[id] = c
			}
		}
	}
	return have
}

func emitCompTZ(b *builder, c *icomp, have map[string]*icomp, seen map[string]bool, rangeStart, rangeEnd time.Time) {
	if c == nil {
		return
	}
	for i := range c.props {
		tzid := strings.TrimSpace(c.props[i].param("TZID"))
		if tzid == "" || seen[tzid] {
			continue
		}
		seen[tzid] = true
		if vtz, ok := have[tzid]; ok {
			writeComponent(b, vtz)
			continue
		}
		if loc := ZoneByID(tzid); loc != nil {
			for _, l := range VTimezoneNormalized(loc, rangeStart.Year(), rangeEnd.Year()) {
				b.add(l)
			}
		}
	}
}

// splitSeries separates the series master (the VEVENT that carries no
// RECURRENCE-ID) from the RECURRENCE-ID overrides, keyed by the occurrence each
// one replaces. A master defines its recurrence set with RRULE, with RDATE, or
// with both; seriesShape decides whether it defines one at all, so a plain single
// event is reported as no series there rather than here.
func splitSeries(cal *icomp) (master *icomp, overrides map[string]*icomp) {
	return masterEvent(cal), overrideEvents(cal)
}

// masterEvent is the master half of splitSeries: the first VEVENT that carries no
// RECURRENCE-ID, or nil.
func masterEvent(cal *icomp) *icomp {
	for _, c := range cal.comps {
		if c.name == "VEVENT" && c.prop("RECURRENCE-ID") == nil {
			return c
		}
	}
	return nil
}

// overrideEvents is the override half of splitSeries: every VEVENT with a readable
// RECURRENCE-ID, keyed by the occurrence it replaces.
func overrideEvents(cal *icomp) map[string]*icomp {
	overrides := map[string]*icomp{}
	for _, c := range cal.comps {
		if c.name != "VEVENT" {
			continue
		}
		if rid := c.prop("RECURRENCE-ID"); rid != nil {
			if t, ok := parseICalInstant(rid); ok {
				overrides[instantKey(t)] = c
			}
		}
	}
	return overrides
}

// excludedInstants collects the occurrences the master's EXDATE lines remove.
func excludedInstants(master *icomp) map[string]bool {
	skip := map[string]bool{}
	for _, t := range exdates(master) {
		skip[instantKey(t)] = true
	}
	return skip
}

// exdates returns every instant the master's EXDATE lines name, resolving each
// list entry's own offset when the zone comes from an inline VTIMEZONE.
func exdates(master *icomp) []time.Time {
	var out []time.Time
	for _, l := range master.propLines("EXDATE") {
		for v := range strings.SplitSeq(l.value, ",") {
			trimmed := strings.TrimSpace(v)
			if trimmed == "" {
				continue
			}
			entryLoc := l.loc
			if l.vzone != nil {
				if perLoc := l.vzone.at(trimmed); perLoc != nil {
					entryLoc = perLoc
				}
			}
			ex := iline{name: "EXDATE", params: l.params, value: trimmed, loc: entryLoc, vzone: l.vzone}
			if t, ok := parseICalInstant(&ex); ok {
				out = append(out, t)
			}
		}
	}
	return out
}

// instantKey normalizes an instant to a UTC comparison key, so an EXDATE or a
// RECURRENCE-ID override value matches the generated occurrence at the same time.
func instantKey(t time.Time) string { return t.UTC().Format("20060102T150405Z") }

// writeInstance emits one expanded VEVENT: the master's UID and descriptive
// properties, with RECURRENCE-ID and the shifted DTSTART/DTEND, and no recurrence
// rules.
func writeInstance(b *builder, master *icomp, start, end time.Time, allDay bool) {
	b.add("BEGIN:VEVENT")
	b.line("UID", master.propText("UID"))
	b.add("DTSTAMP:" + formatICalUTC(start))
	b.add(dtLine("RECURRENCE-ID", start, allDay))
	b.add(dtLine("DTSTART", start, allDay))
	b.add(dtLine("DTEND", end, allDay))
	for _, name := range []string{"SUMMARY", "DESCRIPTION", "LOCATION", "STATUS", "TRANSP", "CLASS", "PRIORITY", "SEQUENCE", "ORGANIZER"} {
		if l := master.prop(name); l != nil {
			b.add(renderIline(*l))
		}
	}
	for _, l := range master.propLines("ATTENDEE") {
		b.add(renderIline(l))
	}
	b.add("END:VEVENT")
}

// writeComponent emits a parsed component verbatim (its content lines and nested
// components), used to pass a RECURRENCE-ID override through unchanged.
func writeComponent(b *builder, c *icomp) {
	b.add("BEGIN:" + c.name)
	for _, l := range c.props {
		b.add(renderIline(l))
	}
	for _, sub := range c.comps {
		writeComponent(b, sub)
	}
	b.add("END:" + c.name)
}

// renderIline serializes a parsed content line back to "NAME;PARAM=v:value", carrying
// its parameters and the (already-escaped) value.
func renderIline(l iline) string {
	var out []byte
	out = append(out, l.name...)
	if len(l.params) > 0 {
		keys := make([]string, 0, len(l.params))
		for k := range l.params {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			for _, v := range l.params[k] {
				out = append(out, ';')
				out = append(out, k...)
				out = append(out, '=')
				out = append(out, v...)
			}
		}
	}
	out = append(out, ':')
	out = append(out, l.value...)
	return string(out)
}
