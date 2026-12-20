package dav

import (
	"strings"
	"time"

	"hermex/internal/oxcical"
)

// CalDAV/CardDAV query filters (RFC 4791 §9.7, RFC 6352 §10.5). The filter tree is
// parsed from the REPORT body and evaluated against each resource's iCalendar or
// vCard text; a resource is returned only when the filter matches. The matcher
// parses just enough of the resource (component tree, properties, parameters,
// DTSTART/DTEND for time-range) to evaluate the filter, it is not a full RFC 5545
// model.

// filter is the <C:filter> of a calendar-query (one VCALENDAR comp-filter) or the
// <C:filter> of an addressbook-query (prop-filters with a test mode).
type filter struct {
	Test        string       `xml:"test,attr"` // CardDAV: anyof (default) | allof
	CompFilters []compFilter `xml:"comp-filter"`
	PropFilters []propFilter `xml:"prop-filter"`
}

type compFilter struct {
	Name         string       `xml:"name,attr"`
	IsNotDefined *struct{}    `xml:"is-not-defined"`
	TimeRange    *timeRange   `xml:"time-range"`
	PropFilters  []propFilter `xml:"prop-filter"`
	CompFilters  []compFilter `xml:"comp-filter"`
}

type propFilter struct {
	Name         string        `xml:"name,attr"`
	Test         string        `xml:"test,attr"` // CardDAV: anyof (default) | allof, over text-matches
	IsNotDefined *struct{}     `xml:"is-not-defined"`
	TimeRange    *timeRange    `xml:"time-range"`
	TextMatches  []textMatch   `xml:"text-match"` // CalDAV: 0..1; CardDAV: 0..n
	ParamFilters []paramFilter `xml:"param-filter"`
}

type paramFilter struct {
	Name         string     `xml:"name,attr"`
	IsNotDefined *struct{}  `xml:"is-not-defined"`
	TextMatch    *textMatch `xml:"text-match"`
}

type timeRange struct {
	Start string `xml:"start,attr"`
	End   string `xml:"end,attr"`
}

type textMatch struct {
	Collation       string `xml:"collation,attr"`
	NegateCondition string `xml:"negate-condition,attr"`
	MatchType       string `xml:"match-type,attr"` // CardDAV: contains|equals|starts-with|ends-with
	Value           string `xml:",chardata"`
}

// --- minimal iCalendar/vCard component model for matching ---

type icalNode struct {
	name  string
	props []icalProp
	kids  []*icalNode
}

type icalProp struct {
	name   string
	params map[string][]string
	value  string
}

// parseICalNode parses iCalendar/vCard text into a component tree. Both formats
// share the BEGIN/END + folded "NAME;PARAM=v:value" line grammar.
func parseICalNode(raw string) *icalNode {
	var stack []*icalNode
	var root *icalNode
	for _, line := range unfoldLines(raw) {
		if line == "" {
			continue
		}
		name, params, value := splitContentLine(line)
		switch strings.ToUpper(name) {
		case "BEGIN":
			n := &icalNode{name: strings.ToUpper(strings.TrimSpace(value))}
			if len(stack) > 0 {
				top := stack[len(stack)-1]
				top.kids = append(top.kids, n)
			} else if root == nil {
				root = n
			}
			stack = append(stack, n)
		case "END":
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		default:
			if len(stack) > 0 {
				top := stack[len(stack)-1]
				top.props = append(top.props, icalProp{name: strings.ToUpper(name), params: params, value: value})
			}
		}
	}
	return root
}

// unfoldLines splits raw into logical lines, joining RFC 5545/6350 continuation
// lines (a physical line starting with space/tab continues the previous one).
func unfoldLines(raw string) []string {
	physical := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	var out []string
	for _, p := range physical {
		if (strings.HasPrefix(p, " ") || strings.HasPrefix(p, "\t")) && len(out) > 0 {
			out[len(out)-1] += p[1:]
			continue
		}
		out = append(out, p)
	}
	return out
}

// splitContentLine splits "NAME;PARAM=v:value" into the name, its parameters, and
// the value (everything after the first unquoted colon).
func splitContentLine(line string) (name string, params map[string][]string, value string) {
	colon := -1
	quoted := false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '"':
			quoted = !quoted
		case ':':
			if !quoted {
				colon = i
			}
		}
		if colon >= 0 {
			break
		}
	}
	left := line
	if colon >= 0 {
		left, value = line[:colon], line[colon+1:]
	}
	parts := strings.Split(left, ";")
	name = strings.TrimSpace(parts[0])
	params = map[string][]string{}
	for _, p := range parts[1:] {
		key, val, ok := strings.Cut(p, "=")
		if !ok {
			continue
		}
		key = strings.ToUpper(strings.TrimSpace(key))
		for v := range strings.SplitSeq(val, ",") {
			params[key] = append(params[key], strings.Trim(strings.TrimSpace(v), `"`))
		}
	}
	return name, params, value
}

func (n *icalNode) propsByName(name string) []icalProp {
	up := strings.ToUpper(name)
	var out []icalProp
	for _, p := range n.props {
		if p.name == up {
			out = append(out, p)
		}
	}
	return out
}

func (p icalProp) param(key string) string {
	if v := p.params[strings.ToUpper(key)]; len(v) > 0 {
		return v[0]
	}
	return ""
}

// --- calendar-query evaluation (RFC 4791 §9.7) ---

// calendarMatches reports whether an iCalendar resource satisfies a calendar-query
// filter using UTC as the fallback floating zone.
func calendarMatches(f *filter, ical string) bool {
	return calendarMatchesWithZone(f, ical, time.UTC)
}

// calendarMatchesWithZone evaluates a calendar-query filter, interpreting floating
// date-times in defaultZone (from REPORT timezone/timezone-id, collection property,
// or owner timezone) and expanding recurring VEVENTs across time-range checks.
func calendarMatchesWithZone(f *filter, ical string, defaultZone *time.Location) bool {
	if f == nil || len(f.CompFilters) == 0 {
		return true
	}
	if defaultZone == nil {
		defaultZone = time.UTC
	}
	root := parseICalNode(ical)
	if root == nil {
		return false
	}
	return matchComp(f.CompFilters[0], []*icalNode{root}, ical, defaultZone)
}

// matchComp evaluates a comp-filter against the candidate components at one level:
// is-not-defined wants none of that name, otherwise at least one must satisfy the
// nested time-range, prop-filters, and comp-filters.
func matchComp(cf compFilter, comps []*icalNode, rawICal string, defaultZone *time.Location) bool {
	var named []*icalNode
	for _, c := range comps {
		if strings.EqualFold(c.name, cf.Name) {
			named = append(named, c)
		}
	}
	if cf.IsNotDefined != nil {
		return len(named) == 0
	}
	for _, c := range named {
		if compSatisfies(cf, c, rawICal, defaultZone) {
			return true
		}
	}
	return false
}

func compSatisfies(cf compFilter, c *icalNode, rawICal string, defaultZone *time.Location) bool {
	if cf.TimeRange != nil && !timeRangeMatchesComp(cf.TimeRange, c, rawICal, defaultZone) {
		return false
	}
	for _, pf := range cf.PropFilters {
		if !matchPropCal(pf, c, defaultZone) {
			return false
		}
	}
	for _, sub := range cf.CompFilters {
		if !matchComp(sub, c.kids, rawICal, defaultZone) {
			return false
		}
	}
	return true
}

// matchPropCal evaluates a prop-filter against a component's properties: at least
// one occurrence must satisfy the (mutually exclusive) time-range or text-match and
// the param-filters.
func matchPropCal(pf propFilter, c *icalNode, defaultZone *time.Location) bool {
	props := c.propsByName(pf.Name)
	if pf.IsNotDefined != nil {
		return len(props) == 0
	}
	for _, p := range props {
		if pf.TimeRange != nil && !propTimeInRange(pf.TimeRange, p, defaultZone) {
			continue
		}
		if propOccurrenceMatches(pf, p) {
			return true
		}
	}
	return false
}

// propOccurrenceMatches evaluates a prop-filter's text-matches (combined by its
// test mode) and param-filters against one property occurrence.
func propOccurrenceMatches(pf propFilter, p icalProp) bool {
	if len(pf.TextMatches) > 0 {
		allof := strings.EqualFold(pf.Test, "allof")
		matchedAny := false
		for i := range pf.TextMatches {
			m := textMatches(&pf.TextMatches[i], unescapeText(p.value))
			if allof && !m {
				return false
			}
			if m {
				matchedAny = true
			}
		}
		if !allof && !matchedAny {
			return false
		}
	}
	for _, paf := range pf.ParamFilters {
		if !matchParam(paf, p) {
			return false
		}
	}
	return true
}

// propTimeInRange reports whether a date-valued property falls within a time-range.
func propTimeInRange(tr *timeRange, p icalProp, defaultZone *time.Location) bool {
	pt, ok := propTimeInZone(p, defaultZone)
	if !ok {
		return false
	}
	t := pt.at
	if rs, okS := parseFilterTime(tr.Start); okS && t.Before(rs) {
		return false
	}
	if re, okE := parseFilterTime(tr.End); okE && !t.Before(re) {
		return false
	}
	return true
}

// --- addressbook-query evaluation (RFC 6352 §10.5) ---

// vcardMatches reports whether a vCard resource satisfies an addressbook-query
// filter. The top-level test combines the prop-filters (anyof by default).
func vcardMatches(f *filter, vcard string) bool {
	if f == nil || len(f.PropFilters) == 0 {
		return true
	}
	card := parseICalNode(vcard)
	if card == nil {
		return false
	}
	allof := strings.EqualFold(f.Test, "allof")
	for _, pf := range f.PropFilters {
		m := matchPropCard(pf, card)
		if allof && !m {
			return false
		}
		if !allof && m {
			return true
		}
	}
	return allof
}

// matchPropCard evaluates one addressbook-query prop-filter against a vCard.
func matchPropCard(pf propFilter, card *icalNode) bool {
	props := card.propsByName(pf.Name)
	if pf.IsNotDefined != nil {
		return len(props) == 0
	}
	for _, p := range props {
		if propOccurrenceMatches(pf, p) {
			return true
		}
	}
	return false
}

func matchParam(paf paramFilter, p icalProp) bool {
	vals := p.params[strings.ToUpper(paf.Name)]
	if paf.IsNotDefined != nil {
		return len(vals) == 0
	}
	if len(vals) == 0 {
		return false
	}
	if paf.TextMatch == nil {
		return true
	}
	for _, v := range vals {
		if textMatches(paf.TextMatch, v) {
			return true
		}
	}
	return false
}

// textMatches applies an RFC 4791/6352 text-match: a substring test by default
// (CardDAV match-type may request equals/starts-with/ends-with), caseless unless an
// octet collation is named, with negate-condition flipping the result.
func textMatches(tm *textMatch, value string) bool {
	got, want := value, tm.Value
	if !strings.Contains(strings.ToLower(tm.Collation), "octet") {
		got, want = strings.ToLower(got), strings.ToLower(want)
	}
	var matched bool
	switch strings.ToLower(tm.MatchType) {
	case "equals":
		matched = got == want
	case "starts-with":
		matched = strings.HasPrefix(got, want)
	case "ends-with":
		matched = strings.HasSuffix(got, want)
	default: // "contains" and the CalDAV default
		matched = strings.Contains(got, want)
	}
	if strings.EqualFold(tm.NegateCondition, "yes") {
		return !matched
	}
	return matched
}

// --- time-range (RFC 4791 §9.9) ---

// eventSpan returns a component's effective [start,end) using UTC as the floating zone.
func eventSpan(c *icalNode) (start, end time.Time, ok bool) {
	return eventSpanInZone(c, time.UTC)
}

// eventSpanInZone returns a component's effective [start,end): DTSTART plus DTEND or
// DURATION (an all-day DTSTART with neither spans one day; a timed DTSTART with
// neither is a zero-length instant). ok is false without a parseable DTSTART.
func eventSpanInZone(c *icalNode, defaultZone *time.Location) (start, end time.Time, ok bool) {
	ds := c.propsByName("DTSTART")
	if len(ds) == 0 {
		return time.Time{}, time.Time{}, false
	}
	st, ok := propTimeInZone(ds[0], defaultZone)
	if !ok {
		return time.Time{}, time.Time{}, false
	}
	start, end = st.at, st.at
	if de := c.propsByName("DTEND"); len(de) > 0 {
		if e, ok := propTimeInZone(de[0], defaultZone); ok {
			end = e.at
		}
	} else if du := c.propsByName("DURATION"); len(du) > 0 {
		if d, ok := oxcical.ParseDuration(du[0].value); ok {
			end = start.Add(d)
		}
	} else if st.allDay {
		end = start.Add(24 * time.Hour)
	}
	return start, end, true
}

// timeRangeMatchesComp reports whether a component's span overlaps the filter range.
// Recurring VEVENTs are expanded across the bounded range so later occurrences match.
func timeRangeMatchesComp(tr *timeRange, c *icalNode, rawICal string, defaultZone *time.Location) bool {
	rangeStart, okS := parseFilterTime(tr.Start)
	rangeEnd, okE := parseFilterTime(tr.End)
	if okS && okE && isRecurringVEvent(c) {
		if spans, rec := oxcical.OccurrencesIn([]byte(rawICal), rangeStart, rangeEnd); rec {
			return len(spans) > 0
		}
	}
	return spanMatchesBounds(c, defaultZone, rangeStart, rangeEnd, okS, okE)
}

func isRecurringVEvent(c *icalNode) bool {
	return strings.EqualFold(c.name, "VEVENT") && hasRecurrenceRule(c)
}

func spanMatchesBounds(c *icalNode, defaultZone *time.Location, rangeStart, rangeEnd time.Time, okS, okE bool) bool {
	start, end, ok := eventSpanInZone(c, defaultZone)
	if !ok {
		return false
	}
	if okS && !end.After(rangeStart) {
		return false
	}
	if okE && !start.Before(rangeEnd) {
		return false
	}
	return true
}

func hasRecurrenceRule(c *icalNode) bool {
	return len(c.propsByName("RRULE")) > 0 || len(c.propsByName("RDATE")) > 0
}

// formatICalUTCZ renders a UTC instant as an iCalendar DATE-TIME with a Z suffix.
func formatICalUTCZ(t time.Time) string { return t.UTC().Format("20060102T150405Z") }

// parseFilterTime parses a time-range bound: an iCalendar UTC DATE-TIME (RFC 4791
// requires the Z form).
func parseFilterTime(v string) (time.Time, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse("20060102T150405Z", v); err == nil {
		return t.UTC(), true
	}
	if t, err := time.Parse("20060102", v); err == nil {
		return t.UTC(), true
	}
	return time.Time{}, false
}

// propTime parses a DTSTART/DTEND value to a UTC instant using UTC as the floating zone.
func propTime(p icalProp) (icalTime, bool) {
	return propTimeInZone(p, time.UTC)
}

// propTimeInZone parses a DTSTART/DTEND value to a UTC instant using defaultZone
// for floating values; allDay marks a VALUE=DATE.
func propTimeInZone(p icalProp, defaultZone *time.Location) (icalTime, bool) {
	v := strings.TrimSpace(p.value)
	if isDateValue(p, v) {
		d, err := time.Parse("20060102", v)
		if err != nil {
			return icalTime{}, false
		}
		return icalTime{at: d.UTC(), allDay: true}, true
	}
	if dt, good := parseDateTimeInZone(p, v, defaultZone); good {
		return icalTime{at: dt}, true
	}
	return icalTime{}, false
}

// icalTime is a parsed DATE or DATE-TIME value: the UTC instant and whether it
// was a whole day.
type icalTime struct {
	at     time.Time
	allDay bool
}

// isDateValue reports whether a property value is a date rather than a date-time,
// either declared with VALUE=DATE or recognizable by its length.
func isDateValue(p icalProp, v string) bool {
	return strings.EqualFold(p.param("VALUE"), "DATE") || (len(v) == 8 && !strings.Contains(v, "T"))
}

// parseDateTimeInZone parses a date-time value to a UTC instant, preferring the
// explicit UTC form, then the canonicalized TZID, then defaultZone for floating times.
func parseDateTimeInZone(p icalProp, v string, defaultZone *time.Location) (time.Time, bool) {
	if strings.HasSuffix(v, "Z") {
		if dt, err := time.Parse("20060102T150405Z", v); err == nil {
			return dt.UTC(), true
		}
	}
	if tzid := p.param("TZID"); tzid != "" {
		if loc := oxcical.ZoneByID(tzid); loc != nil {
			if dt, err := time.ParseInLocation("20060102T150405", v, loc); err == nil {
				return dt.UTC(), true
			}
		}
	}
	if defaultZone == nil {
		defaultZone = time.UTC
	}
	if dt, err := time.ParseInLocation("20060102T150405", v, defaultZone); err == nil {
		return dt.UTC(), true
	}
	return time.Time{}, false
}

// unescapeText reverses RFC 5545/6350 TEXT escaping for matching.
func unescapeText(s string) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			switch s[i+1] {
			case 'n', 'N':
				b = append(b, '\n')
			default:
				b = append(b, s[i+1])
			}
			i++
			continue
		}
		b = append(b, s[i])
	}
	return string(b)
}
