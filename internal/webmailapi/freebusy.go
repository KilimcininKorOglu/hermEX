package webmailapi

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"hermex/internal/directory"
	"hermex/internal/ews"
	"hermex/internal/federation"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcfg"
	"hermex/internal/oxcical"
	"hermex/internal/podbridge"
)

type roomLister interface {
	ListRooms(caller string) ([]directory.GALEntry, error)
}

type roomJSON struct {
	Email           string   `json:"email"`
	Name            string   `json:"name"`
	Capacity        int      `json:"capacity,omitempty"`
	DisplayType     int      `json:"displayType,omitempty"`
	Slug            string   `json:"slug,omitempty"`
	KioskEnabled    bool     `json:"kioskEnabled,omitempty"`
	LocationLabel   string   `json:"locationLabel,omitempty"`
	Floor           string   `json:"floor,omitempty"`
	Building        string   `json:"building,omitempty"`
	Amenities       []string `json:"amenities,omitempty"`
	LinkedEquipment []string `json:"linkedEquipment,omitempty"`
}

// handleRooms lists the organization's bookable rooms for the room picker.
func (s *Server) handleRooms(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	lister, ok := s.auth.(roomLister)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"rooms": []roomJSON{}})
		return
	}
	entries, err := lister.ListRooms(c.Email)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "list failed"})
		return
	}
	cfgByEmail := map[string]directory.RoomKioskConfig{}
	if ks, hasKS := s.kioskDB(); hasKS {
		if cfgs, cErr := ks.ListRoomKioskConfigs(); cErr == nil {
			for i := range cfgs {
				cfgByEmail[strings.ToLower(cfgs[i].RoomEmail)] = cfgs[i]
			}
		}
	}
	rooms := make([]roomJSON, 0, len(entries))
	for _, e := range entries {
		rj := roomJSON{Email: e.Address, Name: e.DisplayName, Capacity: e.Capacity, DisplayType: e.DisplayType}
		if cfg, found := cfgByEmail[strings.ToLower(e.Address)]; found {
			rj.Slug = cfg.Slug
			rj.KioskEnabled = cfg.KioskEnabled
			rj.LocationLabel = cfg.LocationLabel
			rj.Floor = cfg.Floor
			rj.Building = cfg.Building
			rj.Amenities = cfg.BuiltInAmenities
			rj.LinkedEquipment = cfg.LinkedEquipment
		}
		rooms = append(rooms, rj)
	}
	writeJSON(w, http.StatusOK, map[string]any{"rooms": rooms})
}

const freeBusyPerms = mapi.FrightsFreeBusySimple | mapi.FrightsFreeBusyDetailed | mapi.FrightsReadAny

type freeBusyJSON struct {
	User         string         `json:"user"`
	Status       string         `json:"status"`
	Federated    bool           `json:"federated,omitempty"`
	Busy         []busyJSON     `json:"busy"`
	WorkingHours *workHoursJSON `json:"workingHours,omitempty"`
}

type busyJSON struct {
	Start    string `json:"start"`
	End      string `json:"end"`
	Status   int32  `json:"status"`
	BusyType string `json:"busyType"`
	Subject  string `json:"subject,omitempty"`
	Location string `json:"location,omitempty"`
}

type workHoursJSON struct {
	Timezone    string `json:"timezone"`
	StartMinute int    `json:"startMinute"`
	EndMinute   int    `json:"endMinute"`
	WorkDays    []int  `json:"workDays"`
}

// handleFreeBusy returns each requested user's busy intervals and working hours
// within [start, end), gated by the same calendar ACL EWS enforces.
func (s *Server) handleFreeBusy(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	users, start, end, valid := s.parseFreeBusyQuery(r, c.Email)
	if !valid {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad window"})
		return
	}
	out := make([]freeBusyJSON, 0, len(users))
	for _, email := range users {
		busy, wh, status, federated := s.busyWorkHoursAndFed(c, email, start, end)
		out = append(out, freeBusyJSON{
			User:         email,
			Status:       status,
			Federated:    federated,
			Busy:         busy,
			WorkingHours: wh,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"freeBusy": out})
}

func (s *Server) parseFreeBusyQuery(r *http.Request, caller string) (users []string, start, end time.Time, ok bool) {
	q := r.URL.Query()
	var err1, err2 error
	start, err1 = time.Parse(time.RFC3339, q.Get("start"))
	end, err2 = time.Parse(time.RFC3339, q.Get("end"))
	if err1 != nil || err2 != nil || !end.After(start) || end.Sub(start) > ews.MaxAvailabilityWindow {
		return nil, time.Time{}, time.Time{}, false
	}
	users = splitCSV(q.Get("users"))
	if capTargets := maxFreeBusyTargets(); len(users) > capTargets {
		logError("freebusy-truncated", fmt.Errorf("asked for %d targets, cap is %d", len(users), capTargets),
			logging.Fields{"user": caller})
		users = users[:capTargets]
	}
	return users, start, end, true
}

func (s *Server) busyFor(c sessionClaims, email string, start, end time.Time) []busyJSON {
	busy, wh, st := s.busyAndWorkHoursFor(c, email, start, end)
	if wh == nil && st == "" {
		return busy
	}
	return busy
}

func (s *Server) busyAndWorkHoursFor(c sessionClaims, email string, start, end time.Time) ([]busyJSON, *workHoursJSON, string) {
	busy, wh, status, fed := s.busyWorkHoursAndFed(c, email, start, end)
	if fed {
		return busy, wh, status
	}
	return busy, wh, status
}

func (s *Server) busyWorkHoursAndFed(c sessionClaims, email string, start, end time.Time) ([]busyJSON, *workHoursJSON, string, bool) {
	targetPath, ok := s.accounts.Resolve(email)
	if !ok {
		return s.federatedBusyFor(c.Email, email, start, end, "not_found")
	}
	if reach, err := directory.MayReach(s.accounts, c.Email, email); err != nil || !reach {
		if err != nil {
			return []busyJSON{}, nil, "denied", false
		}
		return s.federatedBusyFor(c.Email, email, start, end, "denied")
	}
	owner := strings.EqualFold(email, c.Email) || targetPath == c.Mailbox
	if nodeID, remote := s.remoteUserNode(email); remote {
		busy, wh, st := s.remoteBusyFor(nodeID, c.Email, email, start, end, owner)
		return busy, wh, st, false
	}
	busy, wh, st := localBusyFor(s.accounts, c.Email, email, targetPath, start, end, owner)
	return busy, wh, st, false
}

func (s *Server) federatedBusyFor(caller, email string, start, end time.Time, fallback string) ([]busyJSON, *workHoursJSON, string, bool) {
	if s.Federation == nil {
		return []busyJSON{}, nil, fallback, false
	}
	res := s.Federation.QueryOutbound(context.Background(), federation.QueryRequest{
		Caller:   caller,
		Target:   email,
		Start:    start,
		End:      end,
		Protocol: "webmail",
	})
	if !res.Allowed {
		return []busyJSON{}, nil, fallback, false
	}
	busy := make([]busyJSON, 0, len(res.Events))
	for _, ev := range res.Events {
		if !mapi.BusyStatusOccupies(ev.Status) {
			continue
		}
		item := busyJSON{
			Start:    ev.StartTime,
			End:      ev.EndTime,
			Status:   ev.Status,
			BusyType: busyTypeSlug(ev.Status, ev.BusyType),
		}
		if res.DetailLevel == federation.DetailLimitedDetails && !ev.IsPrivate {
			item.Subject = ev.Subject
			item.Location = ev.Location
		}
		busy = append(busy, item)
	}
	var wh *workHoursJSON
	if res.WorkingHours != nil {
		wh = &workHoursJSON{
			Timezone:    res.WorkingHours.Timezone,
			StartMinute: res.WorkingHours.StartMinute,
			EndMinute:   res.WorkingHours.EndMinute,
			WorkDays:    slices.Clone(res.WorkingHours.WorkDays),
		}
	}
	return busy, wh, "ok", true
}

func localBusyFor(accounts directory.Accounts, caller, email, targetPath string, start, end time.Time, owner bool) ([]busyJSON, *workHoursJSON, string) {
	st, ok := openOtherMailbox(targetPath, "freebusy-open", email)
	if !ok {
		return []busyJSON{}, nil, "error"
	}
	defer closeStore(st)

	if !owner {
		allowed, status := checkLocalFreeBusyACL(st, caller, email)
		if !allowed {
			return []busyJSON{}, nil, status
		}
	}
	events, err := ews.CalendarFreeBusy(st, start, end, false)
	if err != nil {
		logError("freebusy-scan", err, logging.Fields{"user": caller, "target": email})
		return []busyJSON{}, nil, "error"
	}
	busy := toBusyList(events)
	wh := localWorkHours(accounts, email, st)
	return busy, wh, "ok"
}

func checkLocalFreeBusyACL(st *objectstore.Store, caller, email string) (bool, string) {
	perm, err := st.ResolvePermission(int64(mapi.PrivateFIDCalendar), caller)
	if err != nil {
		logError("freebusy-permission", err, logging.Fields{"user": caller, "target": email})
		return false, "error"
	}
	if perm&freeBusyPerms == 0 {
		return false, "denied"
	}
	return true, "ok"
}

func toBusyList(events []ews.CalendarEvent) []busyJSON {
	busy := make([]busyJSON, 0, len(events))
	for _, ev := range events {
		if mapi.BusyStatusOccupies(ev.Status) {
			busy = append(busy, busyJSON{
				Start:    ev.StartTime,
				End:      ev.EndTime,
				Status:   ev.Status,
				BusyType: busyTypeSlug(ev.Status, ev.BusyType),
			})
		}
	}
	return busy
}

func (s *Server) remoteBusyFor(nodeID int, caller, email string, start, end time.Time, owner bool) ([]busyJSON, *workHoursJSON, string) {
	resp, err := s.Bridge.QueryFreeBusy(context.Background(), nodeID, podbridge.FreeBusyReq{
		Caller: caller, Target: email, Start: start, End: end, SkipPerms: owner,
	})
	if err != nil {
		return []busyJSON{}, nil, "error"
	}
	if !resp.Allowed {
		if resp.Error == "not_found" {
			return []busyJSON{}, nil, "not_found"
		}
		return []busyJSON{}, nil, "denied"
	}
	busy := make([]busyJSON, 0, len(resp.Events))
	for _, ev := range resp.Events {
		if mapi.BusyStatusOccupies(ev.Status) {
			busy = append(busy, busyJSON{
				Start:    ev.StartTime,
				End:      ev.EndTime,
				Status:   ev.Status,
				BusyType: busyTypeSlug(ev.Status, ev.BusyType),
			})
		}
	}
	return busy, bridgeWorkHours(s.accounts, email, resp.WorkingHours), "ok"
}

func busyTypeSlug(status int32, label string) string {
	switch status {
	case mapi.BusyFree:
		return "free"
	case mapi.BusyTentative:
		return "tentative"
	case mapi.BusyOOF:
		return "oof"
	case mapi.BusyBusy:
		return "busy"
	}
	low := strings.ToLower(strings.TrimSpace(label))
	if low == "" {
		return "busy"
	}
	return low
}

func localWorkHours(accounts directory.Accounts, email string, st *objectstore.Store) *workHoursJSON {
	wh, found, err := st.GetWorkHours()
	if err != nil || !found {
		wh = oxcfg.DefaultWorkHours()
	}
	tz := resolveFBTimezone(wh.TimeZone.Name, accounts, email)
	return toWorkHoursJSON(tz, wh.StartMinute, wh.EndMinute, wh.WorkDays)
}

func bridgeWorkHours(accounts directory.Accounts, email string, in *podbridge.FreeBusyWorkHours) *workHoursJSON {
	if in == nil {
		tz := resolveFBTimezone("", accounts, email)
		def := oxcfg.DefaultWorkHours()
		return toWorkHoursJSON(tz, def.StartMinute, def.EndMinute, def.WorkDays)
	}
	tz := resolveFBTimezone(in.Timezone, accounts, email)
	days := slices.Clone(in.WorkDays)
	if len(days) == 0 {
		days = []int{1, 2, 3, 4, 5}
	}
	return &workHoursJSON{
		Timezone:    tz,
		StartMinute: in.StartMinute,
		EndMinute:   in.EndMinute,
		WorkDays:    days,
	}
}

func resolveFBTimezone(raw string, accounts directory.Accounts, email string) string {
	if raw != "" {
		if loc := oxcical.ZoneByID(raw); loc != nil {
			return loc.String()
		}
	}
	if accounts != nil {
		if loc := directory.UserZone(accounts, email); loc != nil {
			return loc.String()
		}
	}
	return "UTC"
}

func toWorkHoursJSON(tz string, startMin, endMin int, days []time.Weekday) *workHoursJSON {
	outDays := make([]int, 0, len(days))
	for i := range days {
		outDays = append(outDays, int(days[i]))
	}
	if len(outDays) == 0 {
		outDays = []int{1, 2, 3, 4, 5}
	}
	return &workHoursJSON{
		Timezone:    tz,
		StartMinute: startMin,
		EndMinute:   endMin,
		WorkDays:    outDays,
	}
}

type timeSuggestionJSON struct {
	Start            string   `json:"start"`
	End              string   `json:"end"`
	Score            int      `json:"score"`
	AllFree          bool     `json:"allFree"`
	WithinWorkHours  bool     `json:"withinWorkHours"`
	AvailableCount   int      `json:"availableCount"`
	TotalCount       int      `json:"totalCount"`
	Conflicts        []string `json:"conflicts"`
	OutsideWorkHours []string `json:"outsideWorkHours"`
}

// handleFindTime evaluates candidate meeting slots against all attendees'
// availability and per-attendee working hours, returning top-ranked slots.
func (s *Server) handleFindTime(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	users, start, end, valid := s.parseFreeBusyQuery(r, c.Email)
	if !valid || len(users) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad query"})
		return
	}
	durationMin := clampQueryInt(r.URL.Query().Get("duration"), 30, 5, 480)
	stepMin := clampQueryInt(r.URL.Query().Get("step"), 30, 5, 120)
	limit := clampQueryInt(r.URL.Query().Get("limit"), 10, 1, 50)

	schedules := s.loadAttendeeSchedules(c, users, start, end)
	suggestions := rankTimeSuggestions(schedules, start, end, durationMin, stepMin, limit)
	writeJSON(w, http.StatusOK, map[string]any{"suggestions": suggestions})
}

type attendeeSchedule struct {
	email  string
	status string
	spans  []findTimeSpan
	wh     *workHoursJSON
	loc    *time.Location
}

type findTimeSpan struct {
	start time.Time
	end   time.Time
}

func (s *Server) loadAttendeeSchedules(c sessionClaims, users []string, start, end time.Time) []attendeeSchedule {
	out := make([]attendeeSchedule, 0, len(users))
	for _, email := range users {
		busy, wh, status := s.busyAndWorkHoursFor(c, email, start, end)
		loc := time.UTC
		if wh != nil && wh.Timezone != "" {
			if loaded, err := time.LoadLocation(wh.Timezone); err == nil {
				loc = loaded
			}
		}
		out = append(out, attendeeSchedule{
			email:  email,
			status: status,
			spans:  parseFindTimeSpans(busy),
			wh:     wh,
			loc:    loc,
		})
	}
	return out
}

func parseFindTimeSpans(busy []busyJSON) []findTimeSpan {
	out := make([]findTimeSpan, 0, len(busy))
	for i := range busy {
		s, err1 := time.Parse(time.RFC3339, busy[i].Start)
		e, err2 := time.Parse(time.RFC3339, busy[i].End)
		if err1 == nil && err2 == nil {
			out = append(out, findTimeSpan{start: s, end: e})
		}
	}
	return out
}

func rankTimeSuggestions(schedules []attendeeSchedule, start, end time.Time, durMin, stepMin, limit int) []timeSuggestionJSON {
	dur := time.Duration(durMin) * time.Minute
	step := time.Duration(stepMin) * time.Minute
	var all []timeSuggestionJSON
	for cur := start; !cur.Add(dur).After(end) && len(all) < 5000; cur = cur.Add(step) {
		all = append(all, scoreCandidateSlot(schedules, cur, cur.Add(dur)))
	}
	sort.SliceStable(all, func(i, j int) bool {
		if all[i].Score != all[j].Score {
			return all[i].Score > all[j].Score
		}
		return all[i].Start < all[j].Start
	})
	if len(all) > limit {
		all = all[:limit]
	}
	return all
}

func scoreCandidateSlot(schedules []attendeeSchedule, slotStart, slotEnd time.Time) timeSuggestionJSON {
	conflicts := make([]string, 0)
	outside := make([]string, 0)
	availCount := 0
	for i := range schedules {
		sched := schedules[i]
		if sched.status != "ok" || overlapsAnySpan(sched.spans, slotStart, slotEnd) {
			conflicts = append(conflicts, sched.email)
		} else {
			availCount++
		}
		if !slotWithinWorkHours(sched.wh, sched.loc, slotStart, slotEnd) {
			outside = append(outside, sched.email)
		}
	}
	total := len(schedules)
	allFree := len(conflicts) == 0
	withinWH := len(outside) == 0
	score := availCount*100 - len(conflicts)*150 - len(outside)*20
	if allFree {
		score += 500
	}
	if withinWH {
		score += 200
	}
	return timeSuggestionJSON{
		Start:            slotStart.UTC().Format(time.RFC3339),
		End:              slotEnd.UTC().Format(time.RFC3339),
		Score:            score,
		AllFree:          allFree,
		WithinWorkHours:  withinWH,
		AvailableCount:   availCount,
		TotalCount:       total,
		Conflicts:        conflicts,
		OutsideWorkHours: outside,
	}
}

func overlapsAnySpan(spans []findTimeSpan, start, end time.Time) bool {
	for i := range spans {
		if spans[i].start.Before(end) && spans[i].end.After(start) {
			return true
		}
	}
	return false
}

func slotWithinWorkHours(wh *workHoursJSON, loc *time.Location, start, end time.Time) bool {
	if wh == nil {
		return true
	}
	ls := start.In(loc)
	le := end.In(loc)
	if ls.Year() != le.Year() || ls.YearDay() != le.YearDay() {
		return false
	}
	if !slices.Contains(wh.WorkDays, int(ls.Weekday())) {
		return false
	}
	sMin := ls.Hour()*60 + ls.Minute()
	eMin := le.Hour()*60 + le.Minute()
	return sMin >= wh.StartMinute && eMin <= wh.EndMinute
}

func clampQueryInt(raw string, def, minVal, maxVal int) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return def
	}
	if n < minVal {
		return minVal
	}
	if n > maxVal {
		return maxVal
	}
	return n
}

func splitCSV(s string) []string {
	var out []string
	for p := range strings.SplitSeq(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

const defaultFreeBusyTargets = 100

var freeBusyTargetLimit atomic.Int64

// SetMaxFreeBusyTargets sets how many mailboxes one availability request may fan out to.
func SetMaxFreeBusyTargets(n int64) {
	if n < 0 {
		n = 0
	}
	freeBusyTargetLimit.Store(n)
}

func maxFreeBusyTargets() int {
	if n := freeBusyTargetLimit.Load(); n > 0 {
		return int(n)
	}
	return defaultFreeBusyTargets
}
