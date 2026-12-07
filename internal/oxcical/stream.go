package oxcical

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// MaxStreamEvents bounds the number of VEVENT components parsed from one .ics
// import or remote calendar subscription feed to prevent memory exhaustion.
const MaxStreamEvents = 2000

var errStreamTooManyEvents = errors.New("oxcical: calendar stream exceeds max event limit")

// CalendarMeta captures calendar-level metadata properties (RFC 7986 / Apple / Microsoft).
type CalendarMeta struct {
	Name               string
	Description        string
	Timezone           string
	RefreshIntervalSec int
	Color              string
}

// ImportedSeries groups one master VEVENT and any RECURRENCE-ID overrides sharing a UID.
type ImportedSeries struct {
	UID      string
	Sequence int32
	DTStamp  time.Time
	Summary  string
	Location string
	Start    time.Time
	End      time.Time
	AllDay   bool
	RawICS   []byte
}

// CalendarStream holds parsed VCALENDAR metadata and UID-grouped event series.
type CalendarStream struct {
	Meta      CalendarMeta
	Timezones map[string]*icomp
	Series    []ImportedSeries
}

// StreamOccurrence represents one expanded occurrence from a CalendarStream window query.
type StreamOccurrence struct {
	UID         string
	Summary     string
	Location    string
	Description string
	Start       time.Time
	End         time.Time
	AllDay      bool
	BusyStatus  string
	IsPrivate   bool
	IsRecurring bool
}

type uidGroup struct {
	uid    string
	events []*icomp
}

// ParseCalendarStream parses a multi-event VCALENDAR stream into UID-grouped series.
func ParseCalendarStream(raw []byte) (*CalendarStream, error) {
	cal, err := parseICal(raw)
	if err != nil {
		return nil, err
	}
	tzMap := collectTimezones(cal)
	groups, err := groupCalendarEvents(cal)
	if err != nil {
		return nil, err
	}
	stream := &CalendarStream{
		Meta:      extractCalendarMeta(cal),
		Timezones: tzMap,
		Series:    make([]ImportedSeries, 0, len(groups)),
	}
	for i := range groups {
		series := buildImportedSeries(groups[i], tzMap)
		stream.Series = append(stream.Series, series)
	}
	return stream, nil
}

func collectTimezones(cal *icomp) map[string]*icomp {
	tzMap := make(map[string]*icomp)
	for i := range cal.comps {
		c := cal.comps[i]
		if c.name != "VTIMEZONE" {
			continue
		}
		if id := strings.ToUpper(strings.TrimSpace(c.propText("TZID"))); id != "" {
			if _, exists := tzMap[id]; !exists {
				tzMap[id] = c
			}
		}
	}
	return tzMap
}

func groupCalendarEvents(cal *icomp) ([]uidGroup, error) {
	var groups []uidGroup
	byUID := make(map[string]int)
	count := 0
	for i := range cal.comps {
		c := cal.comps[i]
		if c.name != "VEVENT" {
			continue
		}
		count++
		if count > MaxStreamEvents {
			return nil, errStreamTooManyEvents
		}
		uid := strings.TrimSpace(c.propText("UID"))
		if uid == "" {
			uid = fmt.Sprintf("generated-uid-%d", count)
		}
		key := strings.ToLower(uid)
		idx, ok := byUID[key]
		if !ok {
			byUID[key] = len(groups)
			groups = append(groups, uidGroup{uid: uid, events: []*icomp{c}})
			continue
		}
		groups[idx].events = append(groups[idx].events, c)
	}
	return groups, nil
}

func extractCalendarMeta(cal *icomp) CalendarMeta {
	meta := CalendarMeta{
		Name:        firstPropText(cal, "NAME", "X-WR-CALNAME"),
		Description: firstPropText(cal, "DESCRIPTION", "X-WR-CALDESC"),
		Timezone:    firstPropText(cal, "X-WR-TIMEZONE"),
		Color:       firstPropText(cal, "COLOR", "X-APPLE-CALENDAR-COLOR"),
	}
	if ttl := firstPropText(cal, "REFRESH-INTERVAL", "X-PUBLISHED-TTL"); ttl != "" {
		if d, ok := ParseDuration(ttl); ok && d > 0 {
			meta.RefreshIntervalSec = int(d.Seconds())
		}
	}
	return meta
}

func firstPropText(c *icomp, names ...string) string {
	for i := range names {
		if v := strings.TrimSpace(c.propText(names[i])); v != "" {
			return v
		}
	}
	return ""
}

func buildImportedSeries(g uidGroup, tzMap map[string]*icomp) ImportedSeries {
	primary := pickPrimaryEvent(g.events)
	start, allDay, okStart := parseEventStart(primary)
	var end time.Time
	if okStart {
		end = eventEnd(primary, start, allDay)
	}
	return ImportedSeries{
		UID:      g.uid,
		Sequence: maxEventSequence(g.events),
		DTStamp:  maxEventDTStamp(g.events),
		Summary:  primary.propText("SUMMARY"),
		Location: primary.propText("LOCATION"),
		Start:    start,
		End:      end,
		AllDay:   allDay,
		RawICS:   serializeUIDSeries(g.events, tzMap),
	}
}

func pickPrimaryEvent(events []*icomp) *icomp {
	for i := range events {
		if events[i].prop("RECURRENCE-ID") == nil {
			return events[i]
		}
	}
	return events[0]
}

func parseEventStart(ev *icomp) (time.Time, bool, bool) {
	if dt := ev.prop("DTSTART"); dt != nil {
		return parseICalTime(dt)
	}
	return time.Time{}, false, false
}

func maxEventSequence(events []*icomp) int32 {
	var maxSeq int32
	for i := range events {
		raw := strings.TrimSpace(events[i].propText("SEQUENCE"))
		if raw == "" {
			continue
		}
		if n, err := strconv.ParseInt(raw, 10, 32); err == nil && int32(n) > maxSeq {
			maxSeq = int32(n)
		}
	}
	return maxSeq
}

func maxEventDTStamp(events []*icomp) time.Time {
	var best time.Time
	for i := range events {
		if p := events[i].prop("DTSTAMP"); p != nil {
			if ts, ok := parseICalInstant(p); ok && ts.After(best) {
				best = ts
			}
		}
	}
	return best
}

func serializeUIDSeries(events []*icomp, tzMap map[string]*icomp) []byte {
	b := &builder{}
	b.add("BEGIN:VCALENDAR")
	b.add("VERSION:2.0")
	b.add("PRODID:-//hermEX//Calendar//EN")
	b.add("CALSCALE:GREGORIAN")
	b.add("METHOD:PUBLISH")
	emitReferencedTimezones(b, events, tzMap)
	for i := range events {
		writeComponent(b, events[i])
	}
	b.add("END:VCALENDAR")
	return b.buf.Bytes()
}

func emitReferencedTimezones(b *builder, comps []*icomp, tzMap map[string]*icomp) {
	emitted := make(map[string]bool)
	for i := range comps {
		for j := range comps[i].props {
			tzid := strings.ToUpper(strings.TrimSpace(comps[i].props[j].param("TZID")))
			if tzid == "" || emitted[tzid] {
				continue
			}
			if tz := tzMap[tzid]; tz != nil {
				emitted[tzid] = true
				writeComponent(b, tz)
			}
		}
	}
}

// ExpandInstances returns all event occurrences overlapping [from, to).
func (s *CalendarStream) ExpandInstances(from, to time.Time) []StreamOccurrence {
	var out []StreamOccurrence
	for i := range s.Series {
		out = append(out, expandSingleSeries(s.Series[i], from, to)...)
	}
	return out
}

func expandSingleSeries(ser ImportedSeries, from, to time.Time) []StreamOccurrence {
	cal, err := parseICal(ser.RawICS)
	if err != nil || len(cal.comps) == 0 {
		return nil
	}
	master, overrides := splitSeries(cal)
	insts, recurring := InstancesIn(ser.RawICS, from, to)
	if recurring {
		return buildRecurringOccurrences(ser, master, overrides, insts)
	}
	if master == nil || ser.Start.IsZero() {
		return nil
	}
	if !ser.Start.Before(to) || !ser.End.After(from) {
		return nil
	}
	return []StreamOccurrence{occurrenceFromComp(ser.UID, master, ser.Start, ser.End, ser.AllDay, false)}
}

func buildRecurringOccurrences(ser ImportedSeries, master *icomp, overrides map[string]*icomp, insts []Instance) []StreamOccurrence {
	out := make([]StreamOccurrence, 0, len(insts))
	for i := range insts {
		inst := insts[i]
		src := master
		if ov, ok := overrides[instantKey(inst.At)]; ok {
			src = ov
		}
		if src == nil {
			continue
		}
		out = append(out, occurrenceFromComp(ser.UID, src, inst.Start, inst.End, ser.AllDay, true))
	}
	return out
}

func occurrenceFromComp(uid string, ev *icomp, start, end time.Time, allDay, recurring bool) StreamOccurrence {
	priv := false
	switch strings.ToUpper(strings.TrimSpace(ev.propText("CLASS"))) {
	case "PRIVATE", "CONFIDENTIAL":
		priv = true
	}
	occ := StreamOccurrence{
		UID:         uid,
		Summary:     ev.propText("SUMMARY"),
		Location:    ev.propText("LOCATION"),
		Description: ev.propText("DESCRIPTION"),
		Start:       start,
		End:         end,
		AllDay:      allDay,
		BusyStatus:  streamBusyLabel(ev),
		IsPrivate:   priv,
		IsRecurring: recurring,
	}
	if priv {
		occ.Summary = ""
		occ.Location = ""
		occ.Description = ""
	}
	return occ
}

func streamBusyLabel(ev *icomp) string {
	switch strings.ToUpper(strings.TrimSpace(ev.propText("X-MICROSOFT-CDO-BUSYSTATUS"))) {
	case "FREE":
		return "free"
	case "TENTATIVE":
		return "tentative"
	case "OOF":
		return "oof"
	case "BUSY":
		return "busy"
	}
	if strings.EqualFold(strings.TrimSpace(ev.propText("TRANSP")), "TRANSPARENT") {
		return "free"
	}
	if strings.EqualFold(strings.TrimSpace(ev.propText("STATUS")), "TENTATIVE") {
		return "tentative"
	}
	return "busy"
}

// ExportCalendar merges single-event iCalendar blobs into one RFC 5545 VCALENDAR
// stream with deduplicated VTIMEZONE definitions and RFC 7986 NAME metadata.
func ExportCalendar(name string, eventICS [][]byte) ([]byte, error) {
	b := &builder{}
	b.add("BEGIN:VCALENDAR")
	b.add("VERSION:2.0")
	b.add("PRODID:-//hermEX//Calendar//EN")
	b.add("CALSCALE:GREGORIAN")
	b.add("METHOD:PUBLISH")
	if strings.TrimSpace(name) != "" {
		b.line("NAME", name)
		b.line("X-WR-CALNAME", name)
	}
	seenTZ := make(map[string]bool)
	var events []*icomp
	for i := range eventICS {
		cal, err := parseICal(eventICS[i])
		if err != nil {
			continue
		}
		collectExportComponents(b, cal, seenTZ, &events)
	}
	for i := range events {
		writeComponent(b, events[i])
	}
	b.add("END:VCALENDAR")
	return b.buf.Bytes(), nil
}

func collectExportComponents(b *builder, cal *icomp, seenTZ map[string]bool, events *[]*icomp) {
	for i := range cal.comps {
		c := cal.comps[i]
		if c.name == "VTIMEZONE" {
			id := strings.ToUpper(strings.TrimSpace(c.propText("TZID")))
			if id != "" && !seenTZ[id] {
				seenTZ[id] = true
				writeComponent(b, c)
			}
			continue
		}
		if c.name == "VEVENT" {
			*events = append(*events, c)
		}
	}
}

// SanitizePublicICS strips confidential or restricted properties from one
// event's iCalendar payload according to detailLevel ("availability", "limited",
// or "full") and privacy state.
func SanitizePublicICS(raw []byte, detailLevel string, forcePrivate bool) ([]byte, bool) {
	cal, err := parseICal(raw)
	if err != nil {
		return nil, false
	}
	b := &builder{}
	b.add("BEGIN:VCALENDAR")
	b.add("VERSION:2.0")
	b.add("PRODID:-//hermEX//Calendar//EN")
	for i := range cal.comps {
		c := cal.comps[i]
		if c.name == "VTIMEZONE" {
			writeComponent(b, c)
			continue
		}
		if c.name == "VEVENT" {
			clean := sanitizePublicVEvent(c, detailLevel, forcePrivate)
			writeComponent(b, clean)
		}
	}
	b.add("END:VCALENDAR")
	return b.buf.Bytes(), true
}

func sanitizePublicVEvent(ev *icomp, detailLevel string, forcePrivate bool) *icomp {
	clone := *ev
	priv := forcePrivate || isPrivateClass(ev.propText("CLASS"))
	clone.props = make([]iline, 0, len(ev.props))
	for i := range ev.props {
		p := ev.props[i]
		if shouldDropPublicProp(p.name, detailLevel, priv) {
			continue
		}
		clone.props = append(clone.props, p)
	}
	if priv && clone.prop("CLASS") == nil {
		clone.props = append(clone.props, iline{name: "CLASS", value: "PRIVATE"})
	}
	clone.comps = nil
	return &clone
}

func isPrivateClass(raw string) bool {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "PRIVATE", "CONFIDENTIAL":
		return true
	default:
		return false
	}
}

func shouldDropPublicProp(name, detailLevel string, priv bool) bool {
	if priv || detailLevel == "availability" {
		switch name {
		case "SUMMARY", "LOCATION", "DESCRIPTION", "COMMENT", "ATTENDEE", "ORGANIZER", "ATTACH", "URL", "CONTACT":
			return true
		}
		return false
	}
	if detailLevel == "limited" {
		switch name {
		case "DESCRIPTION", "COMMENT", "ATTENDEE", "ORGANIZER", "ATTACH", "URL", "CONTACT":
			return true
		}
	}
	return false
}

// RewriteICSUID replaces the UID property across every VEVENT in a VCALENDAR payload.
func RewriteICSUID(raw []byte, newUID string) ([]byte, error) {
	cal, err := parseICal(raw)
	if err != nil {
		return nil, err
	}
	b := &builder{}
	b.add("BEGIN:VCALENDAR")
	b.add("VERSION:2.0")
	b.add("PRODID:-//hermEX//Calendar//EN")
	b.add("CALSCALE:GREGORIAN")
	b.add("METHOD:PUBLISH")
	for i := range cal.comps {
		c := cal.comps[i]
		if c.name == "VEVENT" {
			rewriteComponentUID(b, c, newUID)
			continue
		}
		writeComponent(b, c)
	}
	b.add("END:VCALENDAR")
	return b.buf.Bytes(), nil
}

func rewriteComponentUID(b *builder, ev *icomp, newUID string) {
	clone := *ev
	clone.props = make([]iline, 0, len(ev.props)+1)
	wrote := false
	for i := range ev.props {
		p := ev.props[i]
		if p.name == "UID" {
			clone.props = append(clone.props, iline{name: "UID", value: newUID})
			wrote = true
			continue
		}
		clone.props = append(clone.props, p)
	}
	if !wrote {
		clone.props = append(clone.props, iline{name: "UID", value: newUID})
	}
	writeComponent(b, &clone)
}
