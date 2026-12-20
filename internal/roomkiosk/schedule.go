package roomkiosk

import (
	"sort"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcical"
	"hermex/internal/oxcmail"
)

const asfCanceled int32 = 0x4

type rawOccurrence struct {
	eventID        int64
	icalUID        string
	start          time.Time
	end            time.Time
	subject        string
	organizerName  string
	organizerEmail string
	isPrivate      bool
	isRecurring    bool
}

// BuildDisplayState constructs the real-time room tablet state from the room's calendar store.
func BuildDisplayState(
	st *objectstore.Store,
	cfg directory.RoomKioskConfig,
	policy directory.RoomKioskSettings,
	roomName string,
	capacity int,
	checkins []directory.RoomMeetingCheckin,
	now time.Time,
	fallbackTZ string,
) (DisplayState, error) {
	loc := resolveRoomZone(st, fallbackTZ)
	winStart, winEnd := dayWindow(now.In(loc))
	rawOccs, err := scanRoomOccurrences(st, winStart, winEnd)
	if err != nil {
		return DisplayState{}, err
	}
	checkinMap := indexCheckins(checkins)
	hidePriv := cfg.HidePrivateSubjects
	openMin := directory.EffectiveCheckinOpenMinutes(cfg, policy)
	relMin := directory.EffectiveAutoReleaseMinutes(cfg, policy)
	maxBook := directory.EffectiveBookNowMaxMinutes(cfg, policy)

	state := DisplayState{
		RoomEmail:       cfg.RoomEmail,
		RoomName:        nonEmpty(roomName, cfg.RoomEmail),
		Slug:            cfg.Slug,
		Capacity:        capacity,
		LocationLabel:   cfg.LocationLabel,
		Floor:           cfg.Floor,
		Building:        cfg.Building,
		Amenities:       nonNilStrings(cfg.BuiltInAmenities),
		LinkedEquipment: nonNilStrings(cfg.LinkedEquipment),
		Timezone:        loc.String(),
		ServerTime:      now.UTC(),
		Status:          StatusFree,
		PINRequired:     cfg.HasPIN,
		CheckinRequired: cfg.CheckinRequired,
		CheckinOpenMin:  openMin,
		AutoReleaseMin:  relMin,
		AllowServices:   policy.AllowServiceRequests,
		Upcoming:        []DisplayMeeting{},
	}
	meetings := projectMeetings(rawOccs, checkinMap, hidePriv, now)
	populateCurrentAndNext(&state, meetings, cfg.CheckinRequired, openMin, relMin, maxBook, now)
	return state, nil
}

// FindReleaseCandidates returns active meetings whose no-show auto-release deadline has passed.
func FindReleaseCandidates(st *objectstore.Store, releaseAfter time.Duration, now time.Time) ([]ReleaseCandidate, error) {
	winStart := now.Add(-24 * time.Hour)
	winEnd := now.Add(2 * time.Hour)
	occs, err := scanRoomOccurrences(st, winStart, winEnd)
	if err != nil {
		return nil, err
	}
	out := make([]ReleaseCandidate, 0)
	for i := range occs {
		o := occs[i]
		if !o.end.After(now) {
			continue
		}
		if o.start.Add(releaseAfter).After(now) {
			continue
		}
		out = append(out, ReleaseCandidate{
			ICalUID:        o.icalUID,
			Start:          o.start.UTC(),
			End:            o.end.UTC(),
			Subject:        o.subject,
			OrganizerEmail: o.organizerEmail,
		})
	}
	return out, nil
}

func resolveRoomZone(st *objectstore.Store, fallbackTZ string) *time.Location {
	wh, found, err := st.GetWorkHours()
	if err == nil && found && wh.TimeZone.Name != "" {
		if loc := oxcical.ZoneByID(wh.TimeZone.Name); loc != nil {
			return loc
		}
	}
	if tz := strings.TrimSpace(fallbackTZ); tz != "" {
		if loc, err := time.LoadLocation(tz); err == nil {
			return loc
		}
	}
	return time.UTC
}

func dayWindow(localNow time.Time) (time.Time, time.Time) {
	start := time.Date(localNow.Year(), localNow.Month(), localNow.Day(), 0, 0, 0, 0, localNow.Location())
	return start.Add(-2 * time.Hour).UTC(), start.Add(36 * time.Hour).UTC()
}

func scanRoomOccurrences(st *objectstore.Store, winStart, winEnd time.Time) ([]rawOccurrence, error) {
	objs, err := st.ListFolderObjects(int64(mapi.PrivateFIDCalendar))
	if err != nil {
		return nil, err
	}
	opt := oxcical.Options{Resolver: st.GetNamedPropIDs}
	stateTag := namedTag(st, mapi.NameAppointmentStateFlags, mapi.PtLong)
	busyTag := namedTag(st, mapi.NameBusyStatus, mapi.PtLong)
	out := make([]rawOccurrence, 0, len(objs))
	for i := range objs {
		found, ok := extractObjectOccurrences(st, objs[i].ID, opt, stateTag, busyTag, winStart, winEnd)
		if ok {
			out = append(out, found...)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].start.Equal(out[j].start) {
			return out[i].end.Before(out[j].end)
		}
		return out[i].start.Before(out[j].start)
	})
	return out, nil
}

func extractObjectOccurrences(
	st *objectstore.Store,
	objID int64,
	opt oxcical.Options,
	stateTag, busyTag mapi.PropTag,
	winStart, winEnd time.Time,
) ([]rawOccurrence, bool) {
	msg, err := st.OpenMessage(objID)
	if err != nil {
		return nil, false
	}
	if isSingleObjectFreeOrCanceled(msg, stateTag, busyTag) {
		return nil, false
	}
	raw, err := oxcical.Export(msg, opt)
	if err != nil {
		return nil, false
	}
	stream, err := oxcical.ParseCalendarStream(raw)
	if err != nil {
		return nil, false
	}
	msgPriv := messageIsPrivate(msg)
	orgEmail := extractOrganizerEmail(msg, raw)
	orgName := propStr(msg.Props, mapi.PrSentRepresentingName)
	subjFallback := propStr(msg.Props, mapi.PrSubject)
	occs := stream.ExpandInstances(winStart, winEnd)
	out := make([]rawOccurrence, 0, len(occs))
	for i := range occs {
		occ := occs[i]
		if occ.BusyStatus == "free" {
			continue
		}
		out = append(out, rawOccurrence{
			eventID:        objID,
			icalUID:        occ.UID,
			start:          occ.Start.UTC(),
			end:            occ.End.UTC(),
			subject:        nonEmpty(occ.Summary, subjFallback),
			organizerName:  orgName,
			organizerEmail: orgEmail,
			isPrivate:      msgPriv || occ.IsPrivate,
			isRecurring:    occ.IsRecurring,
		})
	}
	return out, len(out) > 0
}

func isSingleObjectFreeOrCanceled(msg *oxcmail.Message, stateTag, busyTag mapi.PropTag) bool {
	if stateTag != 0 {
		if flags, ok := propInt32(msg.Props, stateTag); ok && flags&asfCanceled != 0 {
			return true
		}
	}
	if busyTag != 0 {
		if bs, ok := propInt32(msg.Props, busyTag); ok && bs == mapi.BusyFree {
			return true
		}
	}
	return false
}

func messageIsPrivate(msg *oxcmail.Message) bool {
	if v, ok := msg.Props.Get(mapi.PrSensitivity); ok {
		if sens, isInt := v.(int32); isInt && sens >= 2 {
			return true
		}
	}
	return false
}

func projectMeetings(
	occs []rawOccurrence,
	checkins map[string]directory.RoomMeetingCheckin,
	hidePriv bool,
	now time.Time,
) []DisplayMeeting {
	out := make([]DisplayMeeting, 0, len(occs))
	for i := range occs {
		o := occs[i]
		if !o.end.After(now) {
			continue
		}
		ck, hasCK := checkins[occKey(o.icalUID, o.start)]
		if hasCK && (ck.Status == directory.RoomCheckinStatusReleased || ck.Status == directory.RoomCheckinStatusEnded) {
			continue
		}
		m := DisplayMeeting{
			EventID:        o.eventID,
			ICalUID:        o.icalUID,
			Start:          o.start,
			End:            o.end,
			Subject:        o.subject,
			OrganizerName:  o.organizerName,
			OrganizerEmail: o.organizerEmail,
			IsPrivate:      o.isPrivate,
			IsRecurring:    o.isRecurring,
			CheckedIn:      hasCK && (ck.Status == directory.RoomCheckinStatusCheckedIn || ck.Status == directory.RoomCheckinStatusBookedNow),
			Status:         ck.Status,
		}
		if o.isPrivate && hidePriv {
			m.Subject = ""
			m.OrganizerName = ""
			m.OrganizerEmail = ""
		}
		out = append(out, m)
	}
	return out
}

func populateCurrentAndNext(
	state *DisplayState,
	meetings []DisplayMeeting,
	checkinRequired bool,
	openMin, relMin, maxBook int,
	now time.Time,
) {
	openLead := time.Duration(openMin) * time.Minute
	relAfter := time.Duration(relMin) * time.Minute
	var nextPtr *DisplayMeeting
	for i := range meetings {
		m := meetings[i]
		if state.Current == nil && !m.Start.After(now) && m.End.After(now) {
			cur := m
			state.Current = &cur
			continue
		}
		if nextPtr == nil && m.Start.After(now) {
			nxt := m
			nextPtr = &nxt
		}
		state.Upcoming = append(state.Upcoming, m)
	}
	state.Next = nextPtr
	applyStatusAndActions(state, checkinRequired, openLead, relAfter, maxBook, now)
}

func applyStatusAndActions(
	state *DisplayState,
	checkinRequired bool,
	openLead, relAfter time.Duration,
	maxBook int,
	now time.Time,
) {
	if state.Current != nil {
		applyCurrentMeetingStatus(state, checkinRequired, relAfter)
		state.BookNowDurations = []int{}
		return
	}
	if state.Next != nil && state.Next.Start.Sub(now) <= openLead && checkinRequired && !state.Next.CheckedIn {
		dl := state.Next.Start.Add(relAfter)
		state.Status = StatusCheckinOpen
		state.CanCheckIn = true
		state.ReleaseDeadline = &dl
	} else {
		state.Status = StatusFree
	}
	state.BookNowDurations = ComputeBookNowDurations(state.Next, maxBook, now)
}

func applyCurrentMeetingStatus(state *DisplayState, checkinRequired bool, relAfter time.Duration) {
	if state.Current.CheckedIn || !checkinRequired {
		state.Status = StatusBusy
		state.CanEndEarly = true
		return
	}
	dl := state.Current.Start.Add(relAfter)
	state.Status = StatusCheckinOpen
	state.CanCheckIn = true
	state.CanEndEarly = true
	state.ReleaseDeadline = &dl
}

// ComputeBookNowDurations returns smart quick-book durations capped by the next meeting.
func ComputeBookNowDurations(next *DisplayMeeting, maxMinutes int, now time.Time) []int {
	capMin := maxMinutes
	if capMin <= 0 {
		capMin = directory.DefaultRoomBookNowMaxMin
	}
	if next != nil {
		avail := int(next.Start.Sub(now).Minutes())
		if avail < capMin {
			capMin = avail
		}
	}
	if capMin < 5 {
		return []int{}
	}
	candidates := []int{15, 30, 60}
	out := make([]int, 0, len(candidates))
	for _, d := range candidates {
		if d <= capMin {
			out = append(out, d)
		}
	}
	if len(out) == 0 {
		out = append(out, capMin)
	}
	return out
}

func indexCheckins(items []directory.RoomMeetingCheckin) map[string]directory.RoomMeetingCheckin {
	m := make(map[string]directory.RoomMeetingCheckin, len(items))
	for i := range items {
		m[occKey(items[i].ICalUID, time.Unix(items[i].OccurrenceStart, 0))] = items[i]
	}
	return m
}

func occKey(uid string, start time.Time) string {
	return strings.TrimSpace(uid) + "|" + start.UTC().Format(time.RFC3339)
}

func namedTag(st *objectstore.Store, name mapi.PropertyName, typ mapi.PropType) mapi.PropTag {
	ids, err := st.GetNamedPropIDs(false, []mapi.PropertyName{name})
	if err != nil || len(ids) != 1 || ids[0] == 0 {
		return 0
	}
	return mapi.MakeTag(ids[0], typ)
}

func propStr(props mapi.PropertyValues, tag mapi.PropTag) string {
	if v, ok := props.Get(tag); ok {
		if s, isStr := v.(string); isStr {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func propInt32(props mapi.PropertyValues, tag mapi.PropTag) (int32, bool) {
	if v, ok := props.Get(tag); ok {
		if n, isInt := v.(int32); isInt {
			return n, true
		}
	}
	return 0, false
}

func nonEmpty(v, fallback string) string {
	if trimmed := strings.TrimSpace(v); trimmed != "" {
		return trimmed
	}
	return fallback
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

func extractOrganizerEmail(msg *oxcmail.Message, rawICS []byte) string {
	if addr := propStr(msg.Props, mapi.PrSentRepresentingSmtpAddress); addr != "" {
		return strings.ToLower(addr)
	}
	if addr := propStr(msg.Props, mapi.PrSenderSmtpAddress); addr != "" {
		return strings.ToLower(addr)
	}
	return parseOrganizerFromICS(rawICS)
}

func parseOrganizerFromICS(raw []byte) string {
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		upper := strings.ToUpper(line)
		if !strings.HasPrefix(upper, "ORGANIZER") {
			continue
		}
		_, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		trimmed := strings.TrimSpace(val)
		if len(trimmed) >= 7 && strings.EqualFold(trimmed[:7], "mailto:") {
			trimmed = trimmed[7:]
		}
		return strings.ToLower(strings.TrimSpace(trimmed))
	}
	return ""
}
