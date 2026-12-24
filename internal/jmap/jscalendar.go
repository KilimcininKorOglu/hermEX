package jmap

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcical"
)

func icalToJSCalendarEvents(fid, msgID int64, raw string, expanded bool) []map[string]any {
	lines := unfoldVCardLines(raw)
	var blocks [][]string
	var cur []string
	inEvent := false
	for i := range lines {
		u := strings.ToUpper(strings.TrimSpace(lines[i]))
		if u == "BEGIN:VEVENT" {
			inEvent = true
			cur = nil
			continue
		}
		if u == "END:VEVENT" {
			if inEvent {
				blocks = append(blocks, cur)
				inEvent = false
			}
			continue
		}
		if inEvent {
			cur = append(cur, lines[i])
		}
	}
	out := make([]map[string]any, 0, len(blocks))
	for idx := range blocks {
		ev := parseVEventBlock(fid, msgID, idx, blocks[idx], expanded)
		out = append(out, ev)
	}
	return out
}

func parseVEventBlock(fid, msgID int64, occIdx int, lines []string, expanded bool) map[string]any {
	baseID := formatCollectionObjID("ce", fid, msgID)
	ev := map[string]any{
		"@type":          "Event",
		"id":             baseID,
		"calendarIds":    map[string]bool{CalendarID(fid): true},
		"freeBusyStatus": "busy",
		"privacy":        "public",
		"status":         "confirmed",
		"participants":   map[string]any{},
		"locations":      map[string]any{},
	}
	st := &icalEventParseState{ev: ev}
	for i := range lines {
		st.consumeLine(lines[i])
	}
	applyICalTiming(ev, st)
	if asString(ev["uid"]) == "" {
		ev["uid"] = baseID
	}
	if expanded {
		ev["id"] = baseID + "#" + strconv.Itoa(occIdx)
	}
	return ev
}

type icalEventParseState struct {
	ev          map[string]any
	startRaw    string
	startParams map[string]string
	endRaw      string
	endParams   map[string]string
	durRaw      string
	partSeq     int
}

func (s *icalEventParseState) consumeLine(line string) {
	left, val, ok := strings.Cut(line, ":")
	if !ok {
		return
	}
	name, params := parseICalPropLine(left)
	val = unescapeVCard(val)
	if s.consumeScalarLine(name, val, params) {
		return
	}
	s.consumeStatusAndPartLine(name, val, params)
}

func (s *icalEventParseState) consumeScalarLine(name, val string, params map[string]string) bool {
	switch name {
	case "UID":
		s.ev["uid"] = val
	case "SUMMARY":
		s.ev["title"] = val
	case "DESCRIPTION":
		s.ev["description"] = val
	case "LOCATION":
		if val != "" {
			s.ev["locations"] = map[string]any{"l1": map[string]any{"@type": "Location", "name": val}}
		}
	case "DTSTART":
		s.startRaw, s.startParams = val, params
	case "DTEND":
		s.endRaw, s.endParams = val, params
	case "DURATION":
		s.durRaw = val
	default:
		return false
	}
	return true
}

func (s *icalEventParseState) consumeStatusAndPartLine(name, val string, params map[string]string) {
	switch name {
	case "RECURRENCE-ID":
		recStart, recTZ, _ := parseICalDateTime(val, params["TZID"])
		s.ev["recurrenceId"] = recStart
		if recTZ != "" {
			s.ev["recurrenceIdTimeZone"] = recTZ
		}
	case "RRULE":
		if rule := parseRRuleToJSCalendar(val); len(rule) > 0 {
			s.ev["recurrenceRules"] = []map[string]any{rule}
		}
	case "TRANSP":
		if strings.EqualFold(val, "TRANSPARENT") {
			s.ev["freeBusyStatus"] = "free"
		}
	case "CLASS":
		setNormalizedEnum(s.ev, "privacy", val, map[string]bool{"private": true, "confidential": true, "public": true})
	case "STATUS":
		setNormalizedEnum(s.ev, "status", val, map[string]bool{"confirmed": true, "tentative": true, "cancelled": true})
	case "ORGANIZER", "ATTENDEE":
		s.addParticipant(name, val, params)
	}
}

func setNormalizedEnum(dst map[string]any, field, raw string, allowed map[string]bool) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if allowed[v] {
		dst[field] = v
	}
}

func parseICalPropLine(left string) (string, map[string]string) {
	parts := strings.Split(left, ";")
	name := strings.ToUpper(strings.TrimSpace(parts[0]))
	params := map[string]string{}
	for i := 1; i < len(parts); i++ {
		k, v, ok := strings.Cut(parts[i], "=")
		if ok {
			params[strings.ToUpper(strings.TrimSpace(k))] = strings.Trim(strings.TrimSpace(v), `"`)
		}
	}
	return name, params
}

func (s *icalEventParseState) addParticipant(kind, val string, params map[string]string) {
	addr := strings.TrimPrefix(strings.TrimPrefix(val, "mailto:"), "MAILTO:")
	if addr == "" {
		return
	}
	partsMap, _ := s.ev["participants"].(map[string]any)
	s.partSeq++
	role := "attendee"
	if kind == "ORGANIZER" {
		role = "owner"
	}
	entry := map[string]any{
		"@type": "Participant",
		"email": addr,
		"name":  params["CN"],
		"roles": map[string]bool{role: true},
	}
	if ps := params["PARTSTAT"]; ps != "" {
		entry["participationStatus"] = strings.ToLower(ps)
	}
	partsMap["p"+strconv.Itoa(s.partSeq)] = entry
}

func applyICalTiming(ev map[string]any, st *icalEventParseState) {
	startStr, tz, allDay := parseICalDateTime(st.startRaw, st.startParams["TZID"])
	if startStr != "" {
		ev["start"] = startStr
	}
	if tz != "" {
		ev["timeZone"] = tz
	}
	if allDay {
		ev["showWithoutTime"] = true
	}
	if st.durRaw != "" {
		ev["duration"] = st.durRaw
		return
	}
	startT, okS := parseICalGoTime(st.startRaw)
	endT, okE := parseICalGoTime(st.endRaw)
	if okS && okE && !endT.Before(startT) {
		ev["duration"] = formatISODuration(endT.Sub(startT))
	} else {
		ev["duration"] = "PT1H"
	}
}

func parseICalDateTime(raw, tzid string) (string, string, bool) {
	raw = strings.TrimSpace(raw)
	if len(raw) == 8 {
		t, err := time.Parse("20060102", raw)
		if err == nil {
			return t.Format("2006-01-02T00:00:00"), tzid, true
		}
	}
	isUTC := strings.HasSuffix(raw, "Z")
	clean := strings.TrimSuffix(raw, "Z")
	if t, err := time.Parse("20060102T150405", clean); err == nil {
		if tzid == "" && isUTC {
			tzid = "Etc/UTC"
		}
		return t.Format("2006-01-02T15:04:05"), tzid, false
	}
	return raw, tzid, false
}

func parseICalGoTime(raw string) (time.Time, bool) {
	raw = strings.TrimSpace(raw)
	if len(raw) == 8 {
		t, err := time.Parse("20060102", raw)
		return t.UTC(), err == nil
	}
	if strings.HasSuffix(raw, "Z") {
		t, err := time.Parse("20060102T150405Z", raw)
		return t.UTC(), err == nil
	}
	t, err := time.Parse("20060102T150405", raw)
	return t.UTC(), err == nil
}

func formatISODuration(d time.Duration) string {
	secs := int64(d.Seconds())
	if secs <= 0 {
		return "PT0S"
	}
	days := secs / 86400
	secs %= 86400
	hrs, rem := secs/3600, secs%3600
	mins, remSecs := rem/60, rem%60
	b := []byte{'P'}
	if days > 0 {
		b = fmt.Appendf(b, "%dD", days)
	}
	if hrs > 0 || mins > 0 || remSecs > 0 || days == 0 {
		b = writeISODurationTime(b, hrs, mins, remSecs, days == 0)
	}
	return string(b)
}

func writeISODurationTime(b []byte, hrs, mins, secs int64, allowZero bool) []byte {
	b = append(b, 'T')
	if hrs > 0 {
		b = fmt.Appendf(b, "%dH", hrs)
	}
	if mins > 0 {
		b = fmt.Appendf(b, "%dM", mins)
	}
	if secs > 0 || (hrs == 0 && mins == 0 && allowZero) {
		b = fmt.Appendf(b, "%dS", secs)
	}
	return b
}

func parseRRuleToJSCalendar(raw string) map[string]any {
	rule := map[string]any{"@type": "RecurrenceRule"}
	for part := range strings.SplitSeq(raw, ";") {
		if k, v, ok := strings.Cut(part, "="); ok {
			applyRRuleKV(rule, strings.ToUpper(strings.TrimSpace(k)), v)
		}
	}
	return rule
}

func applyRRuleKV(rule map[string]any, key, val string) {
	if applyRRuleByList(rule, key, val) {
		return
	}
	switch key {
	case "FREQ":
		rule["frequency"] = strings.ToLower(val)
	case "RSCALE":
		rule["rscale"] = strings.ToLower(strings.TrimSpace(val))
	case "SKIP":
		rule["skip"] = strings.ToLower(strings.TrimSpace(val))
	case "INTERVAL":
		setPositiveRRuleInt(rule, "interval", val)
	case "COUNT":
		setPositiveRRuleInt(rule, "count", val)
	case "UNTIL":
		if s, _, _ := parseICalDateTime(val, ""); s != "" {
			rule["until"] = s
		}
	}
}

func applyRRuleByList(rule map[string]any, key, val string) bool {
	switch key {
	case "BYDAY":
		rule["byDay"] = parseRRuleByDay(val)
		return true
	case "BYMONTH":
		rule["byMonth"] = parseRRuleMonths(val)
		return true
	case "BYMONTHDAY":
		rule["byMonthDay"] = parseRRuleInts(val)
		return true
	}
	return false
}

func parseRRuleMonths(val string) []string {
	var out []string
	for item := range strings.SplitSeq(val, ",") {
		if s := strings.ToUpper(strings.TrimSpace(item)); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func parseRRuleInts(val string) []int {
	var out []int
	for item := range strings.SplitSeq(val, ",") {
		if n, err := strconv.Atoi(strings.TrimSpace(item)); err == nil {
			out = append(out, n)
		}
	}
	return out
}

func setPositiveRRuleInt(rule map[string]any, field, val string) {
	if n, err := strconv.Atoi(val); err == nil && n > 0 {
		rule[field] = n
	}
}

func parseRRuleByDay(val string) []map[string]any {
	var out []map[string]any
	for item := range strings.SplitSeq(val, ",") {
		s := strings.ToLower(strings.TrimSpace(item))
		if len(s) >= 2 {
			out = append(out, map[string]any{"@type": "NDay", "day": s[len(s)-2:]})
		}
	}
	return out
}

func jscalendarToICal(ev map[string]any, uid, method string) []byte {
	b := []byte("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//hermEX//JMAP//EN\r\n")
	if method != "" {
		b = fmt.Appendf(b, "METHOD:%s\r\n", strings.ToUpper(method))
	}
	b = append(b, "BEGIN:VEVENT\r\n"...)
	if uid == "" {
		uid = asString(ev["uid"])
	}
	b = fmt.Appendf(b, "UID:%s\r\n", escapeVCard(uid))
	b = fmt.Appendf(b, "DTSTAMP:%s\r\n", time.Now().UTC().Format("20060102T150405Z"))
	b = writeICalEventTiming(b, ev)
	b = writeICalEventFields(b, ev)
	b = writeICalRecurrenceAndParticipants(b, ev)
	b = append(b, "END:VEVENT\r\nEND:VCALENDAR\r\n"...)
	return b
}

func writeICalEventTiming(b []byte, ev map[string]any) []byte {
	startT, ok := parseJSCalStartTime(asString(ev["start"]))
	if !ok {
		startT = time.Now().UTC()
	}
	allDay, _ := asBool(ev["showWithoutTime"])
	dur := parseISODuration(asString(ev["duration"]))
	endT := startT.Add(dur)
	if allDay {
		b = fmt.Appendf(b, "DTSTART;VALUE=DATE:%s\r\n", startT.Format("20060102"))
		return fmt.Appendf(b, "DTEND;VALUE=DATE:%s\r\n", endT.Format("20060102"))
	}
	tz := asString(ev["timeZone"])
	if tz == "" || tz == "Etc/UTC" || tz == "UTC" {
		b = fmt.Appendf(b, "DTSTART:%s\r\n", startT.UTC().Format("20060102T150405Z"))
		return fmt.Appendf(b, "DTEND:%s\r\n", endT.UTC().Format("20060102T150405Z"))
	}
	b = fmt.Appendf(b, "DTSTART;TZID=%s:%s\r\n", tz, startT.Format("20060102T150405"))
	return fmt.Appendf(b, "DTEND;TZID=%s:%s\r\n", tz, endT.Format("20060102T150405"))
}

func writeICalEventFields(b []byte, ev map[string]any) []byte {
	if s := asString(ev["title"]); s != "" {
		b = fmt.Appendf(b, "SUMMARY:%s\r\n", escapeVCard(s))
	}
	if s := asString(ev["description"]); s != "" {
		b = fmt.Appendf(b, "DESCRIPTION:%s\r\n", escapeVCard(s))
	}
	if locs, ok := ev["locations"].(map[string]any); ok {
		for _, k := range sortedMapKeys(locs) {
			if m, ok2 := locs[k].(map[string]any); ok2 && asString(m["name"]) != "" {
				b = fmt.Appendf(b, "LOCATION:%s\r\n", escapeVCard(asString(m["name"])))
				break
			}
		}
	}
	if asString(ev["freeBusyStatus"]) == "free" {
		b = append(b, "TRANSP:TRANSPARENT\r\n"...)
	} else {
		b = append(b, "TRANSP:OPAQUE\r\n"...)
	}
	if p := asString(ev["privacy"]); p != "" {
		b = fmt.Appendf(b, "CLASS:%s\r\n", strings.ToUpper(p))
	}
	if st := asString(ev["status"]); st != "" {
		b = fmt.Appendf(b, "STATUS:%s\r\n", strings.ToUpper(st))
	}
	return b
}

func writeICalRecurrenceAndParticipants(b []byte, ev map[string]any) []byte {
	if rules, ok := ev["recurrenceRules"].([]any); ok && len(rules) > 0 {
		if r, ok2 := rules[0].(map[string]any); ok2 {
			if rline := formatJSCalRRule(r); rline != "" {
				b = fmt.Appendf(b, "RRULE:%s\r\n", rline)
			}
		}
	}
	if parts, ok := ev["participants"].(map[string]any); ok {
		for _, k := range sortedMapKeys(parts) {
			b = writeICalParticipant(b, parts[k])
		}
	}
	return b
}

func writeICalParticipant(b []byte, raw any) []byte {
	m, ok := raw.(map[string]any)
	if !ok {
		return b
	}
	em := asString(m["email"])
	if em == "" {
		return b
	}
	roles, _ := m["roles"].(map[string]any)
	isOwner, _ := asBool(roles["owner"])
	if isOwner {
		return fmt.Appendf(b, "ORGANIZER;CN=\"%s\":mailto:%s\r\n", escapeVCard(asString(m["name"])), em)
	}
	ps := strings.ToUpper(asString(m["participationStatus"]))
	if ps == "" {
		ps = "NEEDS-ACTION"
	}
	return fmt.Appendf(b, "ATTENDEE;CN=\"%s\";PARTSTAT=%s:mailto:%s\r\n", escapeVCard(asString(m["name"])), ps, em)
}

func formatJSCalRRule(r map[string]any) string {
	freq := strings.ToUpper(asString(r["frequency"]))
	if freq == "" {
		return ""
	}
	var parts []string
	rscale := strings.ToUpper(strings.TrimSpace(asString(r["rscale"])))
	if rscale != "" {
		parts = append(parts, "RSCALE="+rscale)
	}
	parts = append(parts, "FREQ="+freq)
	parts = appendJSCalRRuleBounds(parts, r)
	if byDay := formatJSCalRRuleByDay(r["byDay"]); byDay != "" {
		parts = append(parts, "BYDAY="+byDay)
	}
	if byMonth := formatJSCalStringList(r["byMonth"]); byMonth != "" {
		parts = append(parts, "BYMONTH="+strings.ToUpper(byMonth))
	}
	if byMonthDay := formatJSCalIntList(r["byMonthDay"]); byMonthDay != "" {
		parts = append(parts, "BYMONTHDAY="+byMonthDay)
	}
	if rscale != "" {
		if skip := strings.ToUpper(strings.TrimSpace(asString(r["skip"]))); skip != "" {
			parts = append(parts, "SKIP="+skip)
		}
	}
	return strings.Join(parts, ";")
}

func appendJSCalRRuleBounds(parts []string, r map[string]any) []string {
	if iv := asInt(r["interval"], 0); iv > 1 {
		parts = append(parts, "INTERVAL="+strconv.Itoa(iv))
	}
	if cnt := asInt(r["count"], 0); cnt > 0 {
		parts = append(parts, "COUNT="+strconv.Itoa(cnt))
	}
	if u := asString(r["until"]); u != "" {
		if t, ok := parseJSCalStartTime(u); ok {
			parts = append(parts, "UNTIL="+t.UTC().Format("20060102T150405Z"))
		}
	}
	return parts
}

func formatJSCalStringList(raw any) string {
	items, ok := raw.([]any)
	if !ok || len(items) == 0 {
		return ""
	}
	var out []string
	for i := range items {
		if s := strings.TrimSpace(asString(items[i])); s != "" {
			out = append(out, s)
		}
	}
	return strings.Join(out, ",")
}

func formatJSCalIntList(raw any) string {
	items, ok := raw.([]any)
	if !ok || len(items) == 0 {
		return ""
	}
	var out []string
	for i := range items {
		if n := asInt(items[i], 0); n != 0 {
			out = append(out, strconv.Itoa(n))
		}
	}
	return strings.Join(out, ",")
}

func formatJSCalRRuleByDay(raw any) string {
	bd, ok := raw.([]any)
	if !ok || len(bd) == 0 {
		return ""
	}
	var days []string
	for i := range bd {
		if m, ok2 := bd[i].(map[string]any); ok2 {
			if d := strings.ToUpper(asString(m["day"])); d != "" {
				days = append(days, d)
			}
		}
	}
	return strings.Join(days, ",")
}

func parseJSCalStartTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func parseISODuration(raw string) time.Duration {
	if raw == "" || raw[0] != 'P' {
		return time.Hour
	}
	s := strings.TrimPrefix(raw, "P")
	datePart, timePart, hasT := strings.Cut(s, "T")
	var total time.Duration
	if datePart != "" {
		total += parseDurSegment(datePart, map[byte]time.Duration{'D': 24 * time.Hour, 'W': 7 * 24 * time.Hour})
	}
	if hasT && timePart != "" {
		total += parseDurSegment(timePart, map[byte]time.Duration{'H': time.Hour, 'M': time.Minute, 'S': time.Second})
	}
	if total <= 0 {
		return time.Hour
	}
	return total
}

func parseDurSegment(seg string, units map[byte]time.Duration) time.Duration {
	var total time.Duration
	numStart := 0
	for i := 0; i < len(seg); i++ {
		if mult, ok := units[seg[i]]; ok {
			if n, err := strconv.Atoi(seg[numStart:i]); err == nil {
				total += time.Duration(n) * mult
			}
			numStart = i + 1
		}
	}
	return total
}

func replaceCalendarProps(st *objectstore.Store, fid, existingID int64, rawICal []byte) (int64, error) {
	return replaceCalendarPropsWithActor(st, fid, existingID, rawICal, "")
}

func replaceCalendarPropsWithActor(st *objectstore.Store, fid, existingID int64, rawICal []byte, actor string) (int64, error) {
	opt := oxcical.Options{Resolver: st.GetNamedPropIDs}
	msg, err := oxcical.Import(rawICal, opt)
	if err != nil {
		return 0, err
	}
	if existingID == 0 {
		return st.CreateMessage(fid, msg)
	}
	managed, err := oxcical.ManagedTags(opt)
	if err != nil {
		return 0, err
	}
	var absent []mapi.PropTag
	for _, tag := range managed {
		if !msg.Props.Has(tag) {
			absent = append(absent, tag)
		}
	}
	if _, err := st.ModifyMessagePropertiesIfMatchWithRevision(existingID, 0, false, objectstore.RevisionMeta{Actor: actor, Source: "jmap"}, msg.Props, absent...); err != nil {
		return 0, err
	}
	return existingID, nil
}
