package oxcical

import (
	"errors"
	"slices"
	"strings"
	"time"
)

// NormalizeCalendarTimezones rewrites known Windows, vendor-prefixed, and legacy
// IANA TZID references inside an iCalendar stream to canonical IANA identifiers and
// regenerates matching VTIMEZONE definitions from tzdata across the object's year
// span. Unknown custom TZIDs and their VTIMEZONE blocks are preserved unchanged so
// unresolved-zone reporting and custom definitions stay intact.
func NormalizeCalendarTimezones(raw []byte) []byte {
	cal, err := parseICal(raw)
	if err != nil {
		return raw
	}
	startYear, endYear := calendarYearSpan(cal)
	usedCanon := map[string]bool{}
	customTZ := collectUnresolvedVTimezones(cal)
	nonTZComps := make([]*icomp, 0, len(cal.comps))
	for i := range cal.comps {
		c := cal.comps[i]
		if c.name == "VTIMEZONE" {
			continue
		}
		rewriteComponentTZIDs(c, usedCanon)
		nonTZComps = append(nonTZComps, c)
	}
	if len(usedCanon) == 0 && len(customTZ) == 0 {
		return raw
	}
	return emitNormalizedCalendar(cal, usedCanon, customTZ, nonTZComps, startYear, endYear)
}

func emitNormalizedCalendar(cal *icomp, usedCanon map[string]bool, customTZ []*icomp, nonTZComps []*icomp, startYear, endYear int) []byte {
	b := &builder{}
	b.add("BEGIN:VCALENDAR")
	for _, l := range cal.props {
		if strings.EqualFold(l.name, "X-WR-TIMEZONE") {
			if canon, ok := CanonicalZoneID(l.value); ok {
				l.value = canon
			}
		}
		b.add(renderIline(l))
	}
	ids := sortedStringSet(usedCanon)
	for i := range ids {
		if loc := ZoneByID(ids[i]); loc != nil {
			for _, line := range VTimezoneNormalized(loc, startYear, endYear) {
				b.add(line)
			}
		}
	}
	for i := range customTZ {
		writeComponent(b, customTZ[i])
	}
	for i := range nonTZComps {
		writeComponent(b, nonTZComps[i])
	}
	b.add("END:VCALENDAR")
	return b.buf.Bytes()
}

func sortedStringSet(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func collectUnresolvedVTimezones(cal *icomp) []*icomp {
	var out []*icomp
	for i := range cal.comps {
		c := cal.comps[i]
		if c.name != "VTIMEZONE" {
			continue
		}
		tzid := strings.TrimSpace(c.propText("TZID"))
		if _, known := CanonicalZoneID(tzid); known {
			continue
		}
		out = append(out, c)
	}
	return out
}

func rewriteComponentTZIDs(c *icomp, usedCanon map[string]bool) {
	if c == nil || c.name == "VTIMEZONE" {
		return
	}
	for i := range c.props {
		p := &c.props[i]
		vals := p.params["TZID"]
		if len(vals) == 0 {
			continue
		}
		if canon, ok := CanonicalZoneID(vals[0]); ok {
			p.params["TZID"] = []string{canon}
			usedCanon[canon] = true
		}
	}
	for i := range c.comps {
		rewriteComponentTZIDs(c.comps[i], usedCanon)
	}
}

func calendarYearSpan(cal *icomp) (int, int) {
	minYear, maxYear := 0, 0
	for i := range cal.comps {
		c := cal.comps[i]
		if c.name == "VTIMEZONE" {
			continue
		}
		scanComponentYears(c, &minYear, &maxYear)
	}
	if minYear == 0 {
		nowYear := time.Now().UTC().Year()
		return nowYear, nowYear + 1
	}
	if maxYear < minYear+1 {
		maxYear = minYear + 1
	}
	return minYear, maxYear
}

func isYearPropName(name string) bool {
	switch name {
	case "DTSTART", "DTEND", "RECURRENCE-ID", "EXDATE", "RDATE":
		return true
	}
	return false
}

func scanComponentYears(c *icomp, minYear, maxYear *int) {
	for i := range c.props {
		if !isYearPropName(c.props[i].name) {
			continue
		}
		recordYearsFromValue(c.props[i].value, minYear, maxYear)
	}
	for i := range c.comps {
		scanComponentYears(c.comps[i], minYear, maxYear)
	}
}

func recordYearsFromValue(val string, minYear, maxYear *int) {
	for item := range strings.SplitSeq(val, ",") {
		y, ok := yearOfICalToken(strings.TrimSpace(item))
		if !ok {
			continue
		}
		if *minYear == 0 || y < *minYear {
			*minYear = y
		}
		if y > *maxYear {
			*maxYear = y
		}
	}
}

func yearOfICalToken(tok string) (int, bool) {
	if len(tok) < 8 {
		return 0, false
	}
	t, err := time.Parse("20060102", tok[:8])
	if err != nil {
		return 0, false
	}
	return t.Year(), true
}

// StripStandardVTimezones removes VTIMEZONE components whose TZID resolves to a
// canonical IANA zone, implementing RFC 7809 CalDAV-Timezones: F. Unknown custom
// VTIMEZONE definitions are kept so clients can still interpret them.
func StripStandardVTimezones(raw []byte) []byte {
	cal, err := parseICal(raw)
	if err != nil {
		return raw
	}
	b := &builder{}
	b.add("BEGIN:VCALENDAR")
	for _, l := range cal.props {
		b.add(renderIline(l))
	}
	for i := range cal.comps {
		c := cal.comps[i]
		if c.name == "VTIMEZONE" {
			if _, known := CanonicalZoneID(c.propText("TZID")); known {
				continue
			}
		}
		writeComponent(b, c)
	}
	b.add("END:VCALENDAR")
	return b.buf.Bytes()
}

var (
	errInvalidCalendarTimezone = errors.New("oxcical: invalid calendar-timezone VCALENDAR")
	errMultipleVTimezones      = errors.New("oxcical: calendar-timezone must contain exactly one VTIMEZONE")
	errInvalidVTimezoneRule    = errors.New("oxcical: VTIMEZONE lacks usable STANDARD or DAYLIGHT rule")
	errInvalidTimezoneID       = errors.New("oxcical: invalid timezone identifier")
)

// ErrInvalidTimezone returns the sentinel error for an unrecognized timezone identifier.
func ErrInvalidTimezone() error { return errInvalidTimezoneID }

// ValidateCalendarTimezone validates an RFC 4791 section 5.2.2
// CALDAV:calendar-timezone payload: it must be a VCALENDAR containing exactly one
// valid VTIMEZONE component with at least one usable STANDARD/DAYLIGHT rule.
// It returns the normalized canonical bytes and the TZID (canonicalized when known).
func ValidateCalendarTimezone(raw []byte) (normalized []byte, tzid string, err error) {
	cal, err := parseICal(raw)
	if err != nil {
		return nil, "", errInvalidCalendarTimezone
	}
	vtz := singleVTimezone(cal)
	if vtz == nil {
		return nil, "", errMultipleVTimezones
	}
	if parseVZone(vtz) == nil {
		return nil, "", errInvalidVTimezoneRule
	}
	rawID := strings.TrimSpace(vtz.propText("TZID"))
	if canon, ok := CanonicalZoneID(rawID); ok {
		loc := ZoneByID(canon)
		if loc != nil {
			nowYear := time.Now().UTC().Year()
			b := &builder{}
			b.add("BEGIN:VCALENDAR")
			b.add("VERSION:2.0")
			b.add("PRODID:-//hermEX//CalDAV//EN")
			for _, line := range VTimezoneNormalized(loc, nowYear, nowYear+1) {
				b.add(line)
			}
			b.add("END:VCALENDAR")
			return b.buf.Bytes(), canon, nil
		}
	}
	return append([]byte(nil), raw...), rawID, nil
}

func singleVTimezone(cal *icomp) *icomp {
	var found *icomp
	for i := range cal.comps {
		c := cal.comps[i]
		if c.name == "VTIMEZONE" {
			if found != nil {
				return nil
			}
			found = c
			continue
		}
		return nil
	}
	return found
}

// TimezonePreviewOccurrence describes one series occurrence across participant zones.
type TimezonePreviewOccurrence struct {
	StartUTC     string                      `json:"startUtc"`
	EndUTC       string                      `json:"endUtc"`
	Participants []ParticipantZoneOccurrence `json:"participants"`
	HasDSTShift  bool                        `json:"hasDstShift"`
}

// ParticipantZoneOccurrence holds one participant's local wall clock and DST shift.
type ParticipantZoneOccurrence struct {
	Email        string `json:"email,omitempty"`
	Timezone     string `json:"timezone"`
	LocalStart   string `json:"localStart"`
	LocalEnd     string `json:"localEnd"`
	Offset       string `json:"offset"`
	TZAbbr       string `json:"tzAbbr"`
	ShiftMinutes int    `json:"shiftMinutes,omitempty"`
}

// TimezonePreviewParticipant identifies an attendee or organizer timezone to inspect.
type TimezonePreviewParticipant struct {
	Email    string
	Timezone string
}

// MultiTimezoneDSTPreview summarizes local wall clocks and DST drift across zones.
type MultiTimezoneDSTPreview struct {
	BaseTimezone string                      `json:"baseTimezone"`
	Occurrences  []TimezonePreviewOccurrence `json:"occurrences"`
	DSTShifts    int                         `json:"dstShifts"`
}

// PreviewMultiTimezoneDST expands an event (single or recurring) across [from, to)
// and computes each participant's local wall clock plus minute shift relative to the
// first occurrence's local clock time (surfacing mismatched DST transition weeks).
func PreviewMultiTimezoneDST(ical []byte, participants []TimezonePreviewParticipant, baseTZ string, from, to time.Time, maxOccurrences int) MultiTimezoneDSTPreview {
	if maxOccurrences <= 0 {
		maxOccurrences = 26
	}
	canonBase, ok := CanonicalZoneID(baseTZ)
	if !ok {
		canonBase = "UTC"
	}
	spans := previewSpans(ical, from, to, maxOccurrences)
	zones := resolveParticipantZones(participants, canonBase)
	baseMin := make([]int, len(zones))
	out := MultiTimezoneDSTPreview{BaseTimezone: canonBase, Occurrences: make([]TimezonePreviewOccurrence, 0, len(spans))}
	for i := range spans {
		occ := buildPreviewOccurrence(spans[i], zones, baseMin, i == 0)
		if occ.HasDSTShift {
			out.DSTShifts++
		}
		out.Occurrences = append(out.Occurrences, occ)
	}
	return out
}

type resolvedParticipantZone struct {
	email string
	tz    string
	loc   *time.Location
}

func resolveParticipantZones(participants []TimezonePreviewParticipant, fallback string) []resolvedParticipantZone {
	out := make([]resolvedParticipantZone, 0, len(participants))
	for i := range participants {
		tz := fallback
		if canon, ok := CanonicalZoneID(participants[i].Timezone); ok {
			tz = canon
		}
		loc := ZoneByID(tz)
		if loc == nil {
			tz = "UTC"
			loc = time.UTC
		}
		out = append(out, resolvedParticipantZone{email: participants[i].Email, tz: tz, loc: loc})
	}
	return out
}

func previewSpans(ical []byte, from, to time.Time, maxOcc int) []Span {
	spans, recurring := OccurrencesIn(ical, from, to)
	if recurring {
		if len(spans) > maxOcc {
			return spans[:maxOcc]
		}
		return spans
	}
	cal, err := parseICal(ical)
	if err != nil {
		return nil
	}
	ev := primaryEvent(cal)
	if ev == nil {
		return nil
	}
	start, allDay, ok := parseICalTime(ev.prop("DTSTART"))
	if !ok {
		return nil
	}
	return []Span{{Start: start, End: eventEnd(ev, start, allDay)}}
}

func buildPreviewOccurrence(sp Span, zones []resolvedParticipantZone, baseMin []int, isFirst bool) TimezonePreviewOccurrence {
	occ := TimezonePreviewOccurrence{
		StartUTC:     sp.Start.UTC().Format(time.RFC3339),
		EndUTC:       sp.End.UTC().Format(time.RFC3339),
		Participants: make([]ParticipantZoneOccurrence, 0, len(zones)),
	}
	for i := range zones {
		z := zones[i]
		ls := sp.Start.In(z.loc)
		le := sp.End.In(z.loc)
		mins := ls.Hour()*60 + ls.Minute()
		if isFirst {
			baseMin[i] = mins
		}
		shift := mins - baseMin[i]
		if shift != 0 {
			occ.HasDSTShift = true
		}
		abbr, off := ls.Zone()
		occ.Participants = append(occ.Participants, ParticipantZoneOccurrence{
			Email:        z.email,
			Timezone:     z.tz,
			LocalStart:   ls.Format("2006-01-02T15:04"),
			LocalEnd:     le.Format("2006-01-02T15:04"),
			Offset:       formatUTCOffset(off),
			TZAbbr:       abbr,
			ShiftMinutes: shift,
		})
	}
	return occ
}
