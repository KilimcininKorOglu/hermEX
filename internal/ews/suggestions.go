package ews

import (
	"encoding/xml"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

type suggestionsViewOptions struct {
	GoodThreshold                  int         `xml:"GoodThreshold"`
	MaximumResultsByDay            int         `xml:"MaximumResultsByDay"`
	MaximumNonWorkHourResultsByDay int         `xml:"MaximumNonWorkHourResultsByDay"`
	MeetingDurationInMinutes       int         `xml:"MeetingDurationInMinutes"`
	MinimumSuggestionQuality       string      `xml:"MinimumSuggestionQuality"`
	DetailedSuggestionsWindow      *timeWindow `xml:"DetailedSuggestionsWindow"`
	CurrentMeetingTime             string      `xml:"CurrentMeetingTime"`
	GlobalObjectID                 string      `xml:"GlobalObjectId"`
}

type suggestionsResponse struct {
	ResponseMessage          availResponseMessage     `xml:"ResponseMessage"`
	SuggestionDayResultArray *suggestionDayResultWrap `xml:"SuggestionDayResultArray,omitempty"`
}

type suggestionDayResultWrap struct {
	Days []suggestionDayResult `xml:"http://schemas.microsoft.com/exchange/services/2006/types SuggestionDayResult"`
}

type suggestionDayResult struct {
	Date            string          `xml:"Date"`
	DayQuality      string          `xml:"DayQuality"`
	SuggestionArray *suggestionWrap `xml:"SuggestionArray,omitempty"`
}

type suggestionWrap struct {
	Suggestions []suggestionEntry `xml:"Suggestion"`
}

type suggestionEntry struct {
	MeetingTime               string                `xml:"MeetingTime"`
	IsWorkTime                bool                  `xml:"IsWorkTime"`
	SuggestionQuality         string                `xml:"SuggestionQuality"`
	AttendeeConflictDataArray *attendeeConflictWrap `xml:"AttendeeConflictDataArray,omitempty"`
}

type attendeeConflictWrap struct {
	Items []attendeeConflictItem `xml:",any"`
}

type attendeeConflictItem struct {
	XMLName  xml.Name
	BusyType string `xml:"BusyType,omitempty"`
}

// resolveAvailabilityLocation resolves an explicit Win32 SerializableTimeZone to a
// Go time conversion function: UTC = Local + TimeZone.Bias + Period.Bias.
func convertWallTimeWithTZ(wall time.Time, tz *ewsSerializableTZ) time.Time {
	if tz == nil {
		return time.Date(wall.Year(), wall.Month(), wall.Day(), wall.Hour(), wall.Minute(), wall.Second(), wall.Nanosecond(), time.UTC)
	}
	periodBias := tzPeriodBiasAt(wall, tz)
	totalMin := tz.Bias + periodBias
	// Win32 bias is minutes WEST of UTC: UTC = Local + totalMin minutes.
	utc := time.Date(wall.Year(), wall.Month(), wall.Day(), wall.Hour(), wall.Minute(), wall.Second(), wall.Nanosecond(), time.UTC)
	return utc.Add(time.Duration(totalMin) * time.Minute)
}

func tzPeriodBiasAt(wall time.Time, tz *ewsSerializableTZ) int {
	if tz.StandardTime.Month <= 0 || tz.DaylightTime.Month <= 0 {
		return tz.StandardTime.Bias
	}
	stdTransition := transitionTimeInYear(wall.Year(), tz.StandardTime)
	dstTransition := transitionTimeInYear(wall.Year(), tz.DaylightTime)
	if dstTransition.Before(stdTransition) {
		if !wall.Before(dstTransition) && wall.Before(stdTransition) {
			return tz.DaylightTime.Bias
		}
		return tz.StandardTime.Bias
	}
	if !wall.Before(stdTransition) && wall.Before(dstTransition) {
		return tz.StandardTime.Bias
	}
	return tz.DaylightTime.Bias
}

func transitionTimeInYear(year int, t ewsSerializableTZTime) time.Time {
	wd := weekdayFromName(t.DayOfWeek)
	day := nthWeekdayOfMonth(year, time.Month(t.Month), wd, t.DayOrder)
	hh, mm, ss := parseHMS(t.Time)
	return time.Date(year, time.Month(t.Month), day, hh, mm, ss, 0, time.UTC)
}

func weekdayFromName(name string) time.Weekday {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "monday":
		return time.Monday
	case "tuesday":
		return time.Tuesday
	case "wednesday":
		return time.Wednesday
	case "thursday":
		return time.Thursday
	case "friday":
		return time.Friday
	case "saturday":
		return time.Saturday
	default:
		return time.Sunday
	}
}

func nthWeekdayOfMonth(year int, month time.Month, wd time.Weekday, order int) int {
	if order <= 0 {
		return 1
	}
	first := time.Date(year, month, 1, 0, 0, 0, 0, time.UTC)
	delta := (int(wd) - int(first.Weekday()) + 7) % 7
	day := 1 + delta + (order-1)*7
	lastDay := time.Date(year, month+1, 0, 0, 0, 0, 0, time.UTC).Day()
	for day > lastDay {
		day -= 7
	}
	return day
}

func parseHMS(raw string) (h, m, s int) {
	parts := strings.Split(strings.TrimSpace(raw), ":")
	if len(parts) >= 2 {
		hh, okH := atoiBounded(parts[0], 0, 23)
		mm, okM := atoiBounded(parts[1], 0, 59)
		if okH {
			h = hh
		}
		if okM {
			m = mm
		}
	}
	if len(parts) >= 3 {
		ss, okS := atoiBounded(parts[2], 0, 59)
		if okS {
			s = ss
		}
	}
	return h, m, s
}

func atoiBounded(raw string, lo, hi int) (int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < lo || n > hi {
		return 0, false
	}
	return n, true
}

func parseAvailabilityTimeWithTZ(s string, tz *ewsSerializableTZ) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC(), true
	}
	if wall, err := time.Parse("2006-01-02T15:04:05", s); err == nil {
		return convertWallTimeWithTZ(wall, tz), true
	}
	return time.Time{}, false
}

func (s *Server) buildSuggestionsResponse(w http.ResponseWriter, sess *session, mailboxes []mailboxData, tz *ewsSerializableTZ, opts *suggestionsViewOptions) (*suggestionsResponse, bool) {
	if opts == nil || opts.DetailedSuggestionsWindow == nil {
		return nil, true
	}
	winStart, okS := parseAvailabilityTimeWithTZ(opts.DetailedSuggestionsWindow.StartTime, tz)
	winEnd, okE := parseAvailabilityTimeWithTZ(opts.DetailedSuggestionsWindow.EndTime, tz)
	if !okS || !okE {
		writeSOAPFault(w, "ErrorInvalidRequest", "GetUserAvailability: malformed DetailedSuggestionsWindow")
		return nil, false
	}
	if code := timeWindowError(winStart, winEnd); code != "" {
		return &suggestionsResponse{ResponseMessage: availResponseMessage{ResponseClass: "Error", ResponseCode: code}}, true
	}
	durMin := opts.MeetingDurationInMinutes
	if durMin <= 0 {
		durMin = 30
	}
	goodThresh := opts.GoodThreshold
	if goodThresh <= 0 {
		goodThresh = 25
	}
	schedules := s.loadSuggestionSchedules(sess, mailboxes, winStart, winEnd)
	days := buildSuggestionDays(schedules, winStart, winEnd, tz, durMin, goodThresh, opts)
	return &suggestionsResponse{
		ResponseMessage:          availResponseMessage{ResponseClass: "Success", ResponseCode: "NoError"},
		SuggestionDayResultArray: &suggestionDayResultWrap{Days: days},
	}, true
}

type suggAttendee struct {
	email string
	valid bool
	spans []availSpan
	wh    *ewsWorkingHours
}

func (s *Server) loadSuggestionSchedules(sess *session, mailboxes []mailboxData, start, end time.Time) []suggAttendee {
	out := make([]suggAttendee, 0, len(mailboxes))
	for i := range mailboxes {
		email := mailboxes[i].Email.Address
		fb := s.freeBusyForTarget(sess, email, start, end, 30)
		att := suggAttendee{email: email}
		if fb.ResponseMessage.ResponseClass == "Success" && fb.FreeBusyView != nil {
			att.valid = true
			if fb.FreeBusyView.Events != nil {
				att.spans = parseEventSpans(fb.FreeBusyView.Events.Events)
			}
			att.wh = fb.FreeBusyView.WorkingHours
		}
		out = append(out, att)
	}
	return out
}

func buildSuggestionDays(attendees []suggAttendee, start, end time.Time, tz *ewsSerializableTZ, durMin, goodThresh int, opts *suggestionsViewOptions) []suggestionDayResult {
	dur := time.Duration(durMin) * time.Minute
	step := 30 * time.Minute
	dayLimit := clampDayResults(opts.MaximumResultsByDay, 24)
	nonWorkLimit := clampDayResults(opts.MaximumNonWorkHourResultsByDay, dayLimit)
	minQualRank := suggestionQualityRank(opts.MinimumSuggestionQuality)

	var days []suggestionDayResult
	dayStart := time.Date(start.Year(), start.Month(), start.Day(), 0, 0, 0, 0, time.UTC)
	for curDay := dayStart; curDay.Before(end); curDay = curDay.AddDate(0, 0, 1) {
		dayEnd := curDay.AddDate(0, 0, 1)
		if dayEnd.After(end) {
			dayEnd = end
		}
		slotFrom := curDay
		if slotFrom.Before(start) {
			slotFrom = start
		}
		entries, bestRank := buildDaySuggestions(attendees, slotFrom, dayEnd, tz, dur, step, goodThresh, dayLimit, nonWorkLimit, minQualRank)
		days = append(days, suggestionDayResult{
			Date:            curDay.Format("2006-01-02T00:00:00"),
			DayQuality:      suggestionQualityName(bestRank),
			SuggestionArray: &suggestionWrap{Suggestions: entries},
		})
	}
	return days
}

func clampDayResults(raw, def int) int {
	if raw <= 0 {
		return def
	}
	return min(raw, 48)
}

type scoredSuggestionEntry struct {
	entry suggestionEntry
	rank  int
}

func buildDaySuggestions(attendees []suggAttendee, from, to time.Time, tz *ewsSerializableTZ, dur, step time.Duration, goodThresh, dayLimit, nonWorkLimit, minRank int) ([]suggestionEntry, int) {
	var pool []scoredSuggestionEntry
	bestRank := 3
	for cur := from; !cur.Add(dur).After(to); cur = cur.Add(step) {
		entry, qRank := scoreSuggestionSlot(attendees, cur, cur.Add(dur), tz, goodThresh)
		if qRank < bestRank {
			bestRank = qRank
		}
		if qRank <= minRank {
			pool = append(pool, scoredSuggestionEntry{entry: entry, rank: qRank})
		}
	}
	slices.SortStableFunc(pool, func(a, b scoredSuggestionEntry) int {
		if a.entry.IsWorkTime != b.entry.IsWorkTime {
			if a.entry.IsWorkTime {
				return -1
			}
			return 1
		}
		if a.rank != b.rank {
			return a.rank - b.rank
		}
		return strings.Compare(a.entry.MeetingTime, b.entry.MeetingTime)
	})
	out := selectLimitedSuggestions(pool, dayLimit, nonWorkLimit)
	return out, bestRank
}

func selectLimitedSuggestions(pool []scoredSuggestionEntry, dayLimit, nonWorkLimit int) []suggestionEntry {
	var out []suggestionEntry
	nonWorkCount := 0
	for i := range pool {
		e := pool[i].entry
		if len(out) >= dayLimit {
			break
		}
		if !e.IsWorkTime {
			if nonWorkCount >= nonWorkLimit {
				continue
			}
			nonWorkCount++
		}
		out = append(out, e)
	}
	return out
}

func scoreSuggestionSlot(attendees []suggAttendee, slotStart, slotEnd time.Time, tz *ewsSerializableTZ, goodThresh int) (suggestionEntry, int) {
	conflicts := make([]attendeeConflictItem, 0, len(attendees))
	busyCount := 0
	workOK := true
	for i := range attendees {
		att := attendees[i]
		if !att.valid {
			conflicts = append(conflicts, attendeeConflictItem{XMLName: xml.Name{Space: nsTypes, Local: "UnknownAttendeeConflictData"}})
			busyCount++
			continue
		}
		bType := slotBusyType(att.spans, slotStart, slotEnd)
		if bType != "Free" {
			busyCount++
		}
		if !isWithinEWSSugWorkHours(att.wh, tz, slotStart, slotEnd) {
			workOK = false
		}
		conflicts = append(conflicts, attendeeConflictItem{
			XMLName:  xml.Name{Space: nsTypes, Local: "IndividualAttendeeConflictData"},
			BusyType: bType,
		})
	}
	qRank := evaluateSlotQuality(busyCount, len(attendees), goodThresh)
	return suggestionEntry{
		MeetingTime:               slotStart.UTC().Format(time.RFC3339),
		IsWorkTime:                workOK,
		SuggestionQuality:         suggestionQualityName(qRank),
		AttendeeConflictDataArray: &attendeeConflictWrap{Items: conflicts},
	}, qRank
}

func slotBusyType(spans []availSpan, s, e time.Time) string {
	best := 0
	for i := range spans {
		if spans[i].start.Before(e) && spans[i].end.After(s) && spans[i].rank > best {
			best = spans[i].rank
		}
	}
	return busyTypeName(int32(best)) // #nosec G115 -- rank in 0..3
}

func isWithinEWSSugWorkHours(wh *ewsWorkingHours, tz *ewsSerializableTZ, slotStart, slotEnd time.Time) bool {
	if wh == nil || len(wh.WorkingPeriodArray) == 0 {
		return true
	}
	localStart := wallTimeFromUTC(slotStart, tz)
	localEnd := wallTimeFromUTC(slotEnd, tz)
	if localStart.Day() != localEnd.Day() {
		return false
	}
	startMin := localStart.Hour()*60 + localStart.Minute()
	endMin := localEnd.Hour()*60 + localEnd.Minute()
	wp := wh.WorkingPeriodArray[0]
	return startMin >= wp.StartTimeInMinutes && endMin <= wp.EndTimeInMinutes && strings.Contains(wp.DayOfWeek, localStart.Weekday().String())
}

func wallTimeFromUTC(utc time.Time, tz *ewsSerializableTZ) time.Time {
	if tz == nil {
		return utc
	}
	totalMin := tz.Bias + tzPeriodBiasAt(utc, tz)
	return utc.Add(-time.Duration(totalMin) * time.Minute)
}

func evaluateSlotQuality(conflicts, total, goodThresh int) int {
	if total == 0 || conflicts == 0 {
		return 0 // Excellent
	}
	pct := (conflicts * 100) / total
	if pct > 50 {
		return 3 // Poor
	}
	if pct <= goodThresh {
		return 1 // Good
	}
	return 2 // Fair
}

func suggestionQualityRank(name string) int {
	switch name {
	case "Excellent":
		return 0
	case "Good":
		return 1
	case "Fair":
		return 2
	case "Poor":
		return 3
	default:
		return 3
	}
}

func suggestionQualityName(rank int) string {
	switch rank {
	case 0:
		return "Excellent"
	case 1:
		return "Good"
	case 2:
		return "Fair"
	default:
		return "Poor"
	}
}

func canViewPrivateAvailability(st *objectstore.Store, accounts directory.Accounts, caller string, owner bool) bool {
	if owner {
		return true
	}
	if st != nil {
		if allowed, err := st.DelegateCanViewPrivate(caller); err == nil && allowed {
			return true
		}
	}
	if accounts != nil {
		return false
	}
	return false
}
