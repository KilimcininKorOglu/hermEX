package oxcical

import (
	"strings"
	"time"
)

// A series and its exceptions are ONE calendar object: the master VEVENT carries
// the RRULE, and each changed instance is a further VEVENT carrying the same UID
// and a RECURRENCE-ID naming the instance it replaces. An update for one instance
// arrives as an object holding only that second kind, so folding it into the
// stored object is what keeps the series intact; storing it on its own would
// either replace the series or duplicate the instance.

// OccurrenceInstant returns the instance an object overrides: the RECURRENCE-ID of
// its single VEVENT. ok is false when the object carries a series master (it is a
// series, not one instance of one) or no RECURRENCE-ID at all.
func OccurrenceInstant(ical []byte) (time.Time, bool) {
	cal, err := parseICal(ical)
	if err != nil {
		return time.Time{}, false
	}
	return occurrenceInstantOf(cal)
}

// occurrenceInstantOf is OccurrenceInstant on an already-parsed object.
func occurrenceInstantOf(cal *icomp) (time.Time, bool) {
	var at time.Time
	found := false
	for _, c := range cal.comps {
		if c.name != "VEVENT" {
			continue
		}
		rid := c.prop("RECURRENCE-ID")
		if rid == nil {
			return time.Time{}, false // a master rides along: this is a series
		}
		if found {
			return time.Time{}, false // more than one instance: not a single update
		}
		t, ok := parseICalInstant(rid)
		if !ok {
			return time.Time{}, false
		}
		at, found = t, true
	}
	return at, found
}

// MergeOverride folds an occurrence update into a stored recurring object: the
// update's VEVENT replaces the stored override for the same instance, or is added
// when the object carries none for it. Every other component is kept verbatim, and
// a VTIMEZONE the update needs but the stored object lacks is carried over, because
// an instance whose DTSTART names an unknown TZID cannot be placed. ok is false
// when the stored object carries no series master or the update is not one
// occurrence, so the caller leaves the stored object alone.
func MergeOverride(stored, update []byte) ([]byte, bool) {
	storedCal, err := parseICal(stored)
	if err != nil {
		return nil, false
	}
	updateCal, err := parseICal(update)
	if err != nil {
		return nil, false
	}
	at, override, ok := seriesOverride(storedCal, updateCal)
	if !ok {
		return nil, false
	}

	b := &builder{}
	b.add("BEGIN:VCALENDAR")
	for _, l := range storedCal.props {
		b.add(renderIline(l))
	}
	for _, c := range storedCal.comps {
		if isOverrideAt(c, at) {
			continue // replaced below, in the stored object's own component order
		}
		writeComponent(b, c)
	}
	for _, tz := range missingTimezones(storedCal, updateCal) {
		writeComponent(b, tz)
	}
	writeComponent(b, override)
	b.add("END:VCALENDAR")
	return b.buf.Bytes(), true
}

// seriesOverride picks the instance an occurrence update carries for the stored
// series. A RECURRENCE-ID names an instance of the series with the same UID (RFC
// 5545 3.8.4.4), so an instance of another meeting is refused, as is an update to
// an object that is not a series.
func seriesOverride(storedCal, updateCal *icomp) (time.Time, *icomp, bool) {
	master := seriesMaster(storedCal)
	if master == nil {
		return time.Time{}, nil, false
	}
	at, ok := occurrenceInstantOf(updateCal)
	if !ok {
		return time.Time{}, nil, false
	}
	override := overrideAt(updateCal, at)
	if override == nil || override.propText("UID") != master.propText("UID") {
		return time.Time{}, nil, false
	}
	return at, override, true
}

// CancelOccurrence removes one instance from a stored recurring object: its
// override is dropped and the master gains an EXDATE for the instant, so every
// reader stops showing it. ok is false when the object carries no series master.
func CancelOccurrence(stored []byte, at time.Time) ([]byte, bool) {
	return CancelOccurrences(stored, []time.Time{at})
}

// CancelOccurrences removes multiple instances from a stored recurring object by
// dropping matching overrides and appending deduplicated EXDATE properties on the
// series master. When the master uses a TZID, each EXDATE is written in that zone's
// wall clock so DST transitions stay aligned. ok is false when stored carries no
// series master.
func CancelOccurrences(stored []byte, instants []time.Time) ([]byte, bool) {
	if len(instants) == 0 {
		return append([]byte(nil), stored...), true
	}
	cal, err := parseICal(stored)
	if err != nil {
		return nil, false
	}
	master := seriesMaster(cal)
	if master == nil {
		return nil, false
	}
	allDay := isAllDay(master.prop("DTSTART"))
	masterLoc := masterStartZone(master)
	dropKeys := make(map[string]bool, len(instants))
	for i := range instants {
		dropKeys[instantKey(instants[i])] = true
	}

	b := &builder{}
	b.add("BEGIN:VCALENDAR")
	for _, l := range cal.props {
		b.add(renderIline(l))
	}
	for _, c := range cal.comps {
		if isOverrideInSet(c, dropKeys) {
			continue
		}
		if c == master {
			writeMasterWithExdates(b, master, instants, allDay, masterLoc)
			continue
		}
		writeComponent(b, c)
	}
	b.add("END:VCALENDAR")
	return b.buf.Bytes(), true
}

func isOverrideInSet(c *icomp, dropKeys map[string]bool) bool {
	if c.name != "VEVENT" {
		return false
	}
	rid := c.prop("RECURRENCE-ID")
	if rid == nil {
		return false
	}
	t, ok := parseICalInstant(rid)
	return ok && dropKeys[instantKey(t)]
}

func masterStartZone(master *icomp) *time.Location {
	ds := master.prop("DTSTART")
	if ds == nil || isAllDay(ds) {
		return nil
	}
	if tzid := ds.param("TZID"); tzid != "" {
		return ZoneByID(tzid)
	}
	return nil
}

// writeMasterWithExdates emits the master with deduplicated EXDATE lines for
// every instant not already excluded.
func writeMasterWithExdates(b *builder, master *icomp, instants []time.Time, allDay bool, loc *time.Location) {
	b.add("BEGIN:VEVENT")
	for _, l := range master.props {
		b.add(renderIline(l))
	}
	excluded := excludedInstants(master)
	for i := range instants {
		at := instants[i]
		key := instantKey(at)
		if excluded[key] {
			continue
		}
		excluded[key] = true
		b.add(exdateLine(at, allDay, loc))
	}
	for _, sub := range master.comps {
		writeComponent(b, sub)
	}
	b.add("END:VEVENT")
}

func exdateLine(at time.Time, allDay bool, loc *time.Location) string {
	if allDay {
		return dtLine("EXDATE", at, true)
	}
	if loc != nil {
		return "EXDATE;TZID=" + loc.String() + ":" + at.In(loc).Format("20060102T150405")
	}
	return dtLine("EXDATE", at, false)
}

// overrideAt returns the object's VEVENT overriding the given instant, or nil.
func overrideAt(cal *icomp, at time.Time) *icomp {
	for _, c := range cal.comps {
		if isOverrideAt(c, at) {
			return c
		}
	}
	return nil
}

// isOverrideAt reports whether a component is the VEVENT overriding an instant.
// The comparison is on the parsed instant, so a RECURRENCE-ID written in UTC and
// one written with a TZID match when they name the same moment.
func isOverrideAt(c *icomp, at time.Time) bool {
	if c.name != "VEVENT" {
		return false
	}
	rid := c.prop("RECURRENCE-ID")
	if rid == nil {
		return false
	}
	t, ok := parseICalInstant(rid)
	return ok && instantKey(t) == instantKey(at)
}

// missingTimezones returns the update's VTIMEZONE components whose TZID the stored
// object does not already define.
func missingTimezones(stored, update *icomp) []*icomp {
	have := map[string]bool{}
	for _, c := range stored.comps {
		if c.name == "VTIMEZONE" {
			have[strings.ToUpper(c.propText("TZID"))] = true
		}
	}
	var out []*icomp
	for _, c := range update.comps {
		if c.name != "VTIMEZONE" {
			continue
		}
		if id := strings.ToUpper(c.propText("TZID")); id != "" && !have[id] {
			have[id] = true
			out = append(out, c)
		}
	}
	return out
}
