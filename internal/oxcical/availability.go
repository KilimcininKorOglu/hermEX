package oxcical

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"hermex/internal/oxcfg"
)

const (
	maxAvailabilityDays      = 366
	maxAvailabilityInstances = 5000
)

// BusySpan represents a contiguous free-busy busy/unavailable/tentative span
// calculated from RFC 7953 VAVAILABILITY rules.
type BusySpan struct {
	Start  time.Time
	End    time.Time
	FBType string
}

type parsedVAvail struct {
	hasStart bool
	start    time.Time
	hasEnd   bool
	end      time.Time
	busyType string
	priority int
	avails   []*icomp
}

type availRule struct {
	uid   string
	rid   time.Time
	hasID bool
	start time.Time
	dur   time.Duration
	rrule *Recurrence
	rdate []time.Time
	exset map[int64]bool
}

type timeSpan struct {
	start time.Time
	end   time.Time
}

var availabilityPriorityOrder = [10]int{0, 9, 8, 7, 6, 5, 4, 3, 2, 1}

// ValidateAvailability validates an RFC 7953 CALDAV:calendar-availability
// iCalendar payload.
func ValidateAvailability(raw string) error {
	_, err := parseAvailabilityBlocks(raw, nil)
	return err
}

// ExpandAvailability evaluates RFC 7953 VAVAILABILITY/AVAILABLE components over
// [windowStart, windowEnd) and returns merged busy spans ordered by start time.
func ExpandAvailability(raw string, windowStart, windowEnd time.Time, fallbackLoc *time.Location) ([]BusySpan, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	wStart := windowStart.UTC()
	wEnd := windowEnd.UTC()
	if !wEnd.After(wStart) {
		return nil, nil
	}
	if maxEnd := wStart.Add(maxAvailabilityDays * 24 * time.Hour); wEnd.After(maxEnd) {
		wEnd = maxEnd
	}
	blocks, err := parseAvailabilityBlocks(raw, fallbackLoc)
	if err != nil {
		return nil, err
	}
	return evaluateAvailabilityBlocks(blocks, wStart, wEnd, fallbackLoc)
}

func parseAvailabilityBlocks(raw string, fallbackLoc *time.Location) ([]parsedVAvail, error) {
	cal, err := parseICal([]byte(raw))
	if err != nil {
		return nil, err
	}
	var blocks []parsedVAvail
	for _, c := range cal.comps {
		switch c.name {
		case "VTIMEZONE":
		case "VAVAILABILITY":
			b, err := parseVAvailComp(c, fallbackLoc)
			if err != nil {
				return nil, err
			}
			blocks = append(blocks, b)
		default:
			return nil, fmt.Errorf("oxcical: unexpected %s in availability calendar", c.name)
		}
	}
	if len(blocks) == 0 {
		return nil, errors.New("oxcical: availability requires at least one VAVAILABILITY component")
	}
	return blocks, nil
}

func parseVAvailComp(c *icomp, fallbackLoc *time.Location) (parsedVAvail, error) {
	if strings.TrimSpace(c.propText("UID")) == "" {
		return parsedVAvail{}, errors.New("oxcical: VAVAILABILITY missing UID")
	}
	if _, ok := parseICalInstantWithLoc(c.prop("DTSTAMP"), fallbackLoc); !ok {
		return parsedVAvail{}, errors.New("oxcical: VAVAILABILITY missing or invalid DTSTAMP")
	}
	bt, err := parseBusyType(c.prop("BUSYTYPE"))
	if err != nil {
		return parsedVAvail{}, err
	}
	prio, err := parseAvailPriority(c.prop("PRIORITY"))
	if err != nil {
		return parsedVAvail{}, err
	}
	out := parsedVAvail{busyType: bt, priority: prio}
	if err := parseVAvailWindow(c, fallbackLoc, &out); err != nil {
		return parsedVAvail{}, err
	}
	if err := validateVAvailChildren(c, fallbackLoc, &out); err != nil {
		return parsedVAvail{}, err
	}
	return out, nil
}

func parseVAvailWindow(c *icomp, fallbackLoc *time.Location, out *parsedVAvail) error {
	dtStart := c.prop("DTSTART")
	dtEnd := c.prop("DTEND")
	durLine := c.prop("DURATION")
	if dtEnd != nil && durLine != nil {
		return errors.New("oxcical: VAVAILABILITY cannot specify both DTEND and DURATION")
	}
	if durLine != nil && dtStart == nil {
		return errors.New("oxcical: VAVAILABILITY DURATION requires DTSTART")
	}
	if dtStart != nil {
		t, ok := parseAvailDateTime(dtStart, fallbackLoc)
		if !ok {
			return errors.New("oxcical: VAVAILABILITY invalid DTSTART")
		}
		out.hasStart, out.start = true, t.UTC()
	}
	return parseVAvailEnd(dtEnd, durLine, fallbackLoc, out)
}

func parseVAvailEnd(dtEnd, durLine *iline, fallbackLoc *time.Location, out *parsedVAvail) error {
	if dtEnd != nil {
		t, ok := parseAvailDateTime(dtEnd, fallbackLoc)
		if !ok {
			return errors.New("oxcical: VAVAILABILITY invalid DTEND")
		}
		endUTC := t.UTC()
		if out.hasStart && !endUTC.After(out.start) {
			return errors.New("oxcical: VAVAILABILITY DTEND must be after DTSTART")
		}
		out.hasEnd, out.end = true, endUTC
	}
	if durLine != nil {
		d, ok := parseICalDuration(durLine.value)
		if !ok || d <= 0 {
			return errors.New("oxcical: VAVAILABILITY invalid DURATION")
		}
		out.hasEnd, out.end = true, out.start.Add(d)
	}
	return nil
}

func validateVAvailChildren(c *icomp, fallbackLoc *time.Location, out *parsedVAvail) error {
	for _, sub := range c.comps {
		if sub.name != "AVAILABLE" {
			return fmt.Errorf("oxcical: unexpected subcomponent %s in VAVAILABILITY", sub.name)
		}
		if _, err := parseAvailSubComp(sub, fallbackLoc); err != nil {
			return err
		}
		out.avails = append(out.avails, sub)
	}
	return nil
}

func parseAvailSubComp(c *icomp, fallbackLoc *time.Location) (availRule, error) {
	uid := strings.TrimSpace(c.propText("UID"))
	if uid == "" {
		return availRule{}, errors.New("oxcical: AVAILABLE missing UID")
	}
	if _, ok := parseICalInstantWithLoc(c.prop("DTSTAMP"), fallbackLoc); !ok {
		return availRule{}, errors.New("oxcical: AVAILABLE missing or invalid DTSTAMP")
	}
	dtStart, ok := parseAvailDateTime(c.prop("DTSTART"), fallbackLoc)
	if !ok {
		return availRule{}, errors.New("oxcical: AVAILABLE missing or invalid DTSTART")
	}
	dur, err := parseAvailSpanDuration(c, dtStart, fallbackLoc)
	if err != nil {
		return availRule{}, err
	}
	rec, err := parseAvailRRule(c.prop("RRULE"))
	if err != nil {
		return availRule{}, err
	}
	rid, hasID, err := parseAvailRecurrenceID(c.prop("RECURRENCE-ID"), fallbackLoc)
	if err != nil {
		return availRule{}, err
	}
	return availRule{
		uid:   uid,
		rid:   rid,
		hasID: hasID,
		start: dtStart,
		dur:   dur,
		rrule: rec,
		rdate: collectAvailInstants(c.propLines("RDATE"), fallbackLoc),
		exset: collectAvailExdates(c.propLines("EXDATE"), fallbackLoc),
	}, nil
}

func parseAvailSpanDuration(c *icomp, dtStart time.Time, fallbackLoc *time.Location) (time.Duration, error) {
	dtEnd := c.prop("DTEND")
	durLine := c.prop("DURATION")
	if dtEnd != nil && durLine != nil {
		return 0, errors.New("oxcical: AVAILABLE cannot specify both DTEND and DURATION")
	}
	if dtEnd != nil {
		endT, ok := parseAvailDateTime(dtEnd, fallbackLoc)
		if !ok || !endT.After(dtStart) {
			return 0, errors.New("oxcical: AVAILABLE invalid DTEND")
		}
		return endT.Sub(dtStart), nil
	}
	if durLine != nil {
		d, ok := parseICalDuration(durLine.value)
		if !ok || d <= 0 {
			return 0, errors.New("oxcical: AVAILABLE invalid DURATION")
		}
		return d, nil
	}
	return 0, nil
}

func parseAvailRRule(l *iline) (*Recurrence, error) {
	if l == nil {
		return nil, nil
	}
	rec, ok := ParseRRule(l.value)
	if !ok {
		return nil, errors.New("oxcical: AVAILABLE invalid RRULE")
	}
	return &rec, nil
}

func parseAvailRecurrenceID(l *iline, fallbackLoc *time.Location) (time.Time, bool, error) {
	if l == nil {
		return time.Time{}, false, nil
	}
	t, ok := parseAvailDateTime(l, fallbackLoc)
	if !ok {
		return time.Time{}, false, errors.New("oxcical: AVAILABLE invalid RECURRENCE-ID")
	}
	return t.UTC(), true, nil
}

func parseBusyType(l *iline) (string, error) {
	if l == nil {
		return "BUSY-UNAVAILABLE", nil
	}
	v := strings.ToUpper(strings.TrimSpace(l.text()))
	switch v {
	case "BUSY", "BUSY-UNAVAILABLE", "BUSY-TENTATIVE":
		return v, nil
	}
	return "", fmt.Errorf("oxcical: unsupported BUSYTYPE %q", v)
}

func parseAvailPriority(l *iline) (int, error) {
	if l == nil {
		return 0, nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(l.text()))
	if err != nil || n < 0 || n > 9 {
		return 0, fmt.Errorf("oxcical: invalid PRIORITY %q", l.text())
	}
	return n, nil
}

func parseAvailDateTime(l *iline, fallbackLoc *time.Location) (time.Time, bool) {
	if l == nil {
		return time.Time{}, false
	}
	v := strings.TrimSpace(l.value)
	if isDateOnly(l, v) {
		return time.Time{}, false
	}
	return parseICalInstantWithLoc(l, fallbackLoc)
}

func parseICalInstantWithLoc(l *iline, fallbackLoc *time.Location) (time.Time, bool) {
	if l == nil {
		return time.Time{}, false
	}
	v := strings.TrimSpace(l.value)
	if strings.HasSuffix(v, "Z") {
		dt, err := time.Parse("20060102T150405Z", v)
		return dt.UTC(), err == nil
	}
	loc := l.loc
	if loc == nil {
		loc = fallbackLoc
	}
	if loc != nil {
		if dt, err := time.ParseInLocation("20060102T150405", v, loc); err == nil {
			return dt, true
		}
		return time.Time{}, false
	}
	dt, err := time.Parse("20060102T150405", v)
	return dt.UTC(), err == nil
}

func collectAvailInstants(lines []iline, fallbackLoc *time.Location) []time.Time {
	var out []time.Time
	for i := range lines {
		for part := range strings.SplitSeq(lines[i].value, ",") {
			copyLine := lines[i]
			copyLine.value = strings.TrimSpace(part)
			if t, ok := parseICalInstantWithLoc(&copyLine, fallbackLoc); ok {
				out = append(out, t)
			}
		}
	}
	return out
}

func collectAvailExdates(lines []iline, fallbackLoc *time.Location) map[int64]bool {
	out := map[int64]bool{}
	for _, t := range collectAvailInstants(lines, fallbackLoc) {
		out[t.UTC().Unix()] = true
	}
	return out
}

type resolvedBlock struct {
	start    time.Time
	end      time.Time
	busyType string
	priority int
	free     []timeSpan
}

func evaluateAvailabilityBlocks(blocks []parsedVAvail, wStart, wEnd time.Time, fallbackLoc *time.Location) ([]BusySpan, error) {
	resolved, pts := buildResolvedBlocks(blocks, wStart, wEnd, fallbackLoc)
	if len(pts) < 2 {
		return nil, nil
	}
	segBusy := paintAvailabilitySegments(resolved, pts)
	return coalesceBusySpans(pts, segBusy), nil
}

func buildResolvedBlocks(blocks []parsedVAvail, wStart, wEnd time.Time, fallbackLoc *time.Location) ([]resolvedBlock, []time.Time) {
	budget := maxAvailabilityInstances
	pts := []time.Time{wStart, wEnd}
	out := make([]resolvedBlock, 0, len(blocks))
	for i := range blocks {
		b := blocks[i]
		bStart, bEnd, ok := clipBlockWindow(b, wStart, wEnd)
		if !ok {
			continue
		}
		pts = append(pts, bStart, bEnd)
		free := expandAvailComponents(b.avails, bStart, bEnd, &budget, fallbackLoc)
		for _, f := range free {
			pts = append(pts, f.start, f.end)
		}
		out = append(out, resolvedBlock{
			start:    bStart,
			end:      bEnd,
			busyType: b.busyType,
			priority: b.priority,
			free:     free,
		})
	}
	return out, uniqueSortedTimes(pts)
}

func clipBlockWindow(b parsedVAvail, wStart, wEnd time.Time) (time.Time, time.Time, bool) {
	s, e := wStart, wEnd
	if b.hasStart && b.start.After(s) {
		s = b.start
	}
	if b.hasEnd && b.end.Before(e) {
		e = b.end
	}
	return s, e, e.After(s)
}

func expandAvailComponents(avails []*icomp, bStart, bEnd time.Time, budget *int, fallbackLoc *time.Location) []timeSpan {
	if len(avails) == 0 || *budget <= 0 {
		return nil
	}
	rules := parseAvailRuleList(avails, fallbackLoc)
	overrides := collectAvailOverrides(rules)
	var out []timeSpan
	for i := range rules {
		spans := expandOneAvailRule(rules[i], overrides[rules[i].uid], bStart, bEnd, budget)
		out = append(out, spans...)
	}
	return out
}

func parseAvailRuleList(avails []*icomp, fallbackLoc *time.Location) []availRule {
	rules := make([]availRule, 0, len(avails))
	for _, sub := range avails {
		if r, err := parseAvailSubComp(sub, fallbackLoc); err == nil {
			rules = append(rules, r)
		}
	}
	return rules
}

func collectAvailOverrides(rules []availRule) map[string]map[int64]bool {
	out := map[string]map[int64]bool{}
	for i := range rules {
		if !rules[i].hasID {
			continue
		}
		m := out[rules[i].uid]
		if m == nil {
			m = map[int64]bool{}
			out[rules[i].uid] = m
		}
		m[rules[i].rid.UTC().Unix()] = true
	}
	return out
}

func expandOneAvailRule(r availRule, overridden map[int64]bool, bStart, bEnd time.Time, budget *int) []timeSpan {
	if r.dur <= 0 || *budget <= 0 {
		return nil
	}
	if r.hasID {
		return clipAvailInstant(r.start, r.dur, bStart, bEnd, budget)
	}
	starts := collectRuleStarts(r, bStart, bEnd, *budget)
	var out []timeSpan
	for _, st := range starts {
		if *budget <= 0 {
			break
		}
		sec := st.UTC().Unix()
		if r.exset[sec] || overridden[sec] {
			continue
		}
		out = append(out, clipAvailInstant(st, r.dur, bStart, bEnd, budget)...)
	}
	return out
}

func collectRuleStarts(r availRule, bStart, bEnd time.Time, budget int) []time.Time {
	searchStart := bStart.Add(-r.dur)
	var starts []time.Time
	if r.rrule != nil {
		starts = r.rrule.Occurrences(r.start, searchStart, bEnd, budget)
	} else {
		starts = []time.Time{r.start}
	}
	for _, rd := range r.rdate {
		if len(starts) >= budget {
			break
		}
		starts = append(starts, rd)
	}
	return starts
}

func clipAvailInstant(st time.Time, dur time.Duration, bStart, bEnd time.Time, budget *int) []timeSpan {
	s := st.UTC()
	e := s.Add(dur)
	if !e.After(bStart) || !s.Before(bEnd) {
		return nil
	}
	if s.Before(bStart) {
		s = bStart
	}
	if e.After(bEnd) {
		e = bEnd
	}
	if !e.After(s) {
		return nil
	}
	*budget--
	return []timeSpan{{start: s, end: e}}
}

func uniqueSortedTimes(pts []time.Time) []time.Time {
	slices.SortFunc(pts, func(a, b time.Time) int { return a.Compare(b) })
	out := pts[:0]
	for _, p := range pts {
		if len(out) == 0 || !p.Equal(out[len(out)-1]) {
			out = append(out, p)
		}
	}
	return out
}

func paintAvailabilitySegments(blocks []resolvedBlock, pts []time.Time) []string {
	segBusy := make([]string, len(pts)-1)
	for _, prio := range availabilityPriorityOrder {
		paintPriorityTier(blocks, prio, pts, segBusy)
	}
	return segBusy
}

func paintPriorityTier(blocks []resolvedBlock, prio int, pts []time.Time, segBusy []string) {
	tier := blocksAtPriority(blocks, prio)
	if len(tier) == 0 {
		return
	}
	for i := range segBusy {
		s, e := pts[i], pts[i+1]
		if next, changed := evalSegmentForTier(tier, s, e); changed {
			segBusy[i] = next
		}
	}
}

func blocksAtPriority(blocks []resolvedBlock, prio int) []resolvedBlock {
	var out []resolvedBlock
	for i := range blocks {
		if blocks[i].priority == prio {
			out = append(out, blocks[i])
		}
	}
	return out
}

func evalSegmentForTier(tier []resolvedBlock, s, e time.Time) (string, bool) {
	covered := false
	bestBusy := ""
	isFree := false
	for i := range tier {
		b := &tier[i]
		if b.start.After(s) || b.end.Before(e) {
			continue
		}
		covered = true
		bestBusy = strongerBusyType(bestBusy, b.busyType)
		if spanListCovers(b.free, s, e) {
			isFree = true
		}
	}
	if !covered {
		return "", false
	}
	if isFree {
		return "", true
	}
	return bestBusy, true
}

func spanListCovers(spans []timeSpan, s, e time.Time) bool {
	for i := range spans {
		if !spans[i].start.After(s) && !spans[i].end.Before(e) {
			return true
		}
	}
	return false
}

func strongerBusyType(cur, next string) string {
	if busyRank(next) > busyRank(cur) {
		return next
	}
	return cur
}

func busyRank(fb string) int {
	switch fb {
	case "BUSY":
		return 3
	case "BUSY-UNAVAILABLE":
		return 2
	case "BUSY-TENTATIVE":
		return 1
	}
	return 0
}

func coalesceBusySpans(pts []time.Time, segBusy []string) []BusySpan {
	var out []BusySpan
	for i, fb := range segBusy {
		if fb == "" {
			continue
		}
		s, e := pts[i], pts[i+1]
		if n := len(out); n > 0 && out[n-1].FBType == fb && out[n-1].End.Equal(s) {
			out[n-1].End = e
			continue
		}
		out = append(out, BusySpan{Start: s, End: e, FBType: fb})
	}
	return out
}

// WorkHoursToVAvailability renders an [MS-OXOCFG] WorkHours configuration as an
// RFC 7953 VCALENDAR/VAVAILABILITY object.
func WorkHoursToVAvailability(wh oxcfg.WorkHours) string {
	if wh.EndMinute <= wh.StartMinute || wh.StartMinute < 0 || wh.EndMinute > 1440 {
		wh = oxcfg.DefaultWorkHours()
	}
	loc, tzid := resolveWorkHoursZone(wh.TimeZone)
	b := &builder{}
	b.add("BEGIN:VCALENDAR")
	b.add("VERSION:2.0")
	b.add("PRODID:-//hermEX//CalDAV//EN")
	if tzid != "" {
		for _, line := range VTimezone(loc, 2024) {
			b.add(line)
		}
	}
	b.add("BEGIN:VAVAILABILITY")
	b.add("UID:workhours-availability")
	b.add("DTSTAMP:20240101T000000Z")
	b.add("BUSYTYPE:BUSY-UNAVAILABLE")
	appendWorkHoursAvailable(b, wh, loc, tzid)
	b.add("END:VAVAILABILITY")
	b.add("END:VCALENDAR")
	return string(b.buf.Bytes())
}

func appendWorkHoursAvailable(b *builder, wh oxcfg.WorkHours, loc *time.Location, tzid string) {
	days := byDayList(wh.WorkDays)
	if len(days) == 0 {
		return
	}
	anchor := firstWorkDayAnchor(wh.WorkDays, loc)
	startDT := time.Date(anchor.Year(), anchor.Month(), anchor.Day(), wh.StartMinute/60, wh.StartMinute%60, 0, 0, loc)
	endDT := time.Date(anchor.Year(), anchor.Month(), anchor.Day(), 0, 0, 0, 0, loc).Add(time.Duration(wh.EndMinute) * time.Minute)
	b.add("BEGIN:AVAILABLE")
	b.add("UID:workhours-slot")
	b.add("DTSTAMP:20240101T000000Z")
	b.add(availTimeLine("DTSTART", startDT, tzid))
	b.add(availTimeLine("DTEND", endDT, tzid))
	b.add("RRULE:FREQ=WEEKLY;BYDAY=" + strings.Join(days, ","))
	b.add("END:AVAILABLE")
}

func resolveWorkHoursZone(tz oxcfg.WorkHoursTimeZone) (*time.Location, string) {
	if name := strings.TrimSpace(tz.Name); name != "" {
		if loc := namedZone(name); loc != nil && loc != time.UTC {
			return loc, loc.String()
		}
	}
	if tz.HasBias && tz.BiasMinutes != 0 {
		return time.FixedZone(formatBiasZoneName(tz.BiasMinutes), -tz.BiasMinutes*60), formatBiasZoneName(tz.BiasMinutes)
	}
	return time.UTC, ""
}

func formatBiasZoneName(biasMinutes int) string {
	eastMin := -biasMinutes
	sign := "+"
	if eastMin < 0 {
		sign = "-"
		eastMin = -eastMin
	}
	return fmt.Sprintf("UTC%s%02d:%02d", sign, eastMin/60, eastMin%60)
}

func availTimeLine(name string, t time.Time, tzid string) string {
	if tzid == "" {
		return name + ":" + formatICalUTC(t)
	}
	return name + ";TZID=" + tzid + ":" + t.Format("20060102T150405")
}

func byDayList(days []time.Weekday) []string {
	out := make([]string, 0, len(days))
	for _, d := range days {
		if d >= time.Sunday && d <= time.Saturday {
			out = append(out, weekdayCode(d))
		}
	}
	return out
}

func firstWorkDayAnchor(days []time.Weekday, loc *time.Location) time.Time {
	base := time.Date(2024, time.January, 1, 0, 0, 0, 0, loc) // Monday
	if len(days) == 0 {
		return base
	}
	target := days[0]
	for i := range 7 {
		cand := base.AddDate(0, 0, i)
		if cand.Weekday() == target {
			return cand
		}
	}
	return base
}

// VAvailabilityToWorkHours converts a simple recurring weekly VAVAILABILITY
// object into oxcfg.WorkHours. Complex rules return ok=false so callers preserve
// lossless iCalendar without corrupting WorkHours.
func VAvailabilityToWorkHours(raw string) (oxcfg.WorkHours, bool) {
	blocks, err := parseAvailabilityBlocks(raw, nil)
	if err != nil || len(blocks) != 1 {
		return oxcfg.WorkHours{}, false
	}
	b := blocks[0]
	if !isSimpleWorkHoursBlock(b) {
		return oxcfg.WorkHours{}, false
	}
	return extractSimpleWorkHours(b.avails[0])
}

func isSimpleWorkHoursBlock(b parsedVAvail) bool {
	return !b.hasStart && !b.hasEnd && b.priority == 0 &&
		(b.busyType == "" || b.busyType == "BUSY-UNAVAILABLE") &&
		len(b.avails) == 1
}

func extractSimpleWorkHours(avail *icomp) (oxcfg.WorkHours, bool) {
	rule, err := parseAvailSubComp(avail, nil)
	if err != nil || !isSimpleWeeklyAvailRule(rule) {
		return oxcfg.WorkHours{}, false
	}
	startMin := rule.start.Hour()*60 + rule.start.Minute()
	endMin := startMin + int(rule.dur/time.Minute)
	if rule.dur%time.Minute != 0 || endMin <= startMin || endMin > 1440 {
		return oxcfg.WorkHours{}, false
	}
	days, ok := weekdaysFromByDay(rule.rrule.Weekdays)
	if !ok {
		return oxcfg.WorkHours{}, false
	}
	dtProp := avail.prop("DTSTART")
	tz := oxcfg.BuildWorkHoursTimeZone(rule.start.Location(), dtProp.param("TZID"), rule.start.Year())
	return oxcfg.WorkHours{
		StartMinute: startMin,
		EndMinute:   endMin,
		WorkDays:    days,
		TimeZone:    tz,
	}, true
}

func isSimpleWeeklyAvailRule(r availRule) bool {
	return !r.hasID && len(r.rdate) == 0 && len(r.exset) == 0 &&
		r.rrule != nil && strings.EqualFold(r.rrule.Freq, "WEEKLY") &&
		r.rrule.Interval <= 1 && r.rrule.Count == 0 && r.rrule.Until.IsZero() &&
		len(r.rrule.Weekdays) > 0
}

func weekdaysFromByDay(tokens []string) ([]time.Weekday, bool) {
	out := make([]time.Weekday, 0, len(tokens))
	for _, tok := range tokens {
		wd, ok := weekdayToken(tok)
		if !ok {
			return nil, false
		}
		out = append(out, wd)
	}
	if len(out) == 0 {
		return nil, false
	}
	return out, true
}
