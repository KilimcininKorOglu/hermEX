package roomkiosk

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcical"
)

// ErrSlotConflict is returned when a Book Now request overlaps an existing busy meeting.
var ErrSlotConflict = errors.New("roomkiosk: room is already booked during this window")

// ErrMeetingNotFound is returned when the targeted meeting UID does not exist in the room calendar.
var ErrMeetingNotFound = errors.New("roomkiosk: meeting not found")

// BookNow creates an instant ad-hoc appointment in the room's calendar if the slot is free.
func BookNow(st *objectstore.Store, roomEmail string, req BookNowRequest, maxMinutes int, now time.Time) (BookNowResult, error) {
	start, end, err := validateBookNowWindow(st, req.DurationMinutes, maxMinutes, now)
	if err != nil {
		return BookNowResult{}, err
	}
	uid := newKioskUID()
	subject := nonEmpty(req.Subject, "Ad-hoc Meeting")
	orgEmail := strings.ToLower(strings.TrimSpace(req.OrganizerEmail))
	orgName := strings.TrimSpace(req.OrganizerName)
	rawICS := buildBookNowICal(uid, roomEmail, subject, orgEmail, orgName, start, end, now.UTC())
	msg, err := oxcical.Import(rawICS, oxcical.Options{Resolver: st.GetNamedPropIDs})
	if err != nil {
		return BookNowResult{}, err
	}
	stampBookNowProps(&msg.Props, subject, orgEmail, orgName)
	id, err := st.CreateMessage(int64(mapi.PrivateFIDCalendar), msg)
	if err != nil {
		return BookNowResult{}, err
	}
	markEventBusy(st, id)
	return BookNowResult{
		EventID: id, ICalUID: uid, Start: start, End: end,
		Subject: subject, OrganizerName: orgName, OrganizerEmail: orgEmail,
	}, nil
}

func validateBookNowWindow(st *objectstore.Store, dur, maxMinutes int, now time.Time) (time.Time, time.Time, error) {
	if maxMinutes <= 0 {
		maxMinutes = 60
	}
	if dur < 5 || dur > maxMinutes {
		return time.Time{}, time.Time{}, fmt.Errorf("roomkiosk: duration %d must be 5..%d minutes", dur, maxMinutes)
	}
	start := now.UTC().Truncate(time.Minute)
	end := start.Add(time.Duration(dur) * time.Minute)
	conflict, err := hasBusyOverlap(st, start, end)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	if conflict {
		return time.Time{}, time.Time{}, ErrSlotConflict
	}
	return start, end, nil
}

func stampBookNowProps(props *mapi.PropertyValues, subject, orgEmail, orgName string) {
	props.Set(mapi.PrSubject, subject)
	props.Set(mapi.PrNormalizedSubject, subject)
	props.Set(mapi.PrMessageClass, "IPM.Appointment")
	if orgEmail != "" {
		props.Set(mapi.PrSentRepresentingSmtpAddress, orgEmail)
		props.Set(mapi.PrSentRepresentingEmailAddress, orgEmail)
		props.Set(mapi.PrSentRepresentingAddrType, "SMTP")
	}
	if orgName != "" {
		props.Set(mapi.PrSentRepresentingName, orgName)
	}
}

func markEventBusy(st *objectstore.Store, id int64) {
	if busyTag := ensureNamedTag(st, mapi.NameBusyStatus, mapi.PtLong); busyTag != 0 {
		if mErr := st.ModifyMessageProperties(id, mapi.PropertyValues{{Tag: busyTag, Value: int32(mapi.BusyBusy)}}); mErr != nil {
			st.LogSwallowedError("roomkiosk.booknow.busy", mErr)
		}
	}
}

// EndEarly shortens an active single meeting to now, or cancels an unstarted / recurring occurrence.
func EndEarly(st *objectstore.Store, icalUID string, occStart, now time.Time) (ReleaseResult, error) {
	id, ok := findEventByICalUID(st, icalUID)
	if !ok {
		return ReleaseResult{}, ErrMeetingNotFound
	}
	msg, err := st.OpenMessage(id)
	if err != nil {
		return ReleaseResult{}, err
	}
	opt := oxcical.Options{Resolver: st.GetNamedPropIDs}
	raw, err := oxcical.Export(msg, opt)
	if err != nil {
		return ReleaseResult{}, err
	}
	if _, isSeries := oxcical.InstanceCancelled(raw, occStart); isSeries {
		return cancelSeriesOccurrence(st, id, raw, occStart)
	}
	return shortenOrFreeSingle(st, id, msg.Props, raw, now.UTC())
}

func shortenOrFreeSingle(st *objectstore.Store, id int64, props mapi.PropertyValues, raw []byte, now time.Time) (ReleaseResult, error) {
	startTag := ensureNamedTag(st, mapi.NameAppointmentStartWhole, mapi.PtSysTime)
	endTag := ensureNamedTag(st, mapi.NameAppointmentEndWhole, mapi.PtSysTime)
	start := propNTTime(props, startTag)
	end := propNTTime(props, endTag)
	if !start.IsZero() && now.After(start) && (end.IsZero() || now.Before(end)) {
		clipped := now.Truncate(time.Minute)
		if !clipped.After(start) {
			return markSingleCanceled(st, id, props, raw)
		}
		update := mapi.PropertyValues{{Tag: endTag, Value: mapi.UnixToNTTime(clipped)}}
		if revised, ok := replaceICalDTEnd(raw, clipped); ok {
			update.Set(mapi.PrIcalOriginal, revised)
		}
		return ReleaseResult{Released: true, Series: false, Reason: "ended_early"}, st.ModifyMessageProperties(id, update)
	}
	return markSingleCanceled(st, id, props, raw)
}

func propNTTime(props mapi.PropertyValues, tag mapi.PropTag) time.Time {
	if v, ok := props.Get(tag); ok {
		if nt, isNT := v.(uint64); isNT {
			return mapi.NTTimeToUnix(nt).UTC()
		}
	}
	return time.Time{}
}

func markSingleCanceled(st *objectstore.Store, id int64, props mapi.PropertyValues, raw []byte) (ReleaseResult, error) {
	stateTag := ensureNamedTag(st, mapi.NameAppointmentStateFlags, mapi.PtLong)
	busyTag := ensureNamedTag(st, mapi.NameBusyStatus, mapi.PtLong)
	curFlags, hasFlags := propInt32(props, stateTag)
	if !hasFlags {
		curFlags = 0
	}
	update := mapi.PropertyValues{
		{Tag: stateTag, Value: curFlags | asfCanceled},
		{Tag: busyTag, Value: int32(mapi.BusyFree)},
	}
	if revised, ok := oxcical.CancelBody(raw, 1); ok {
		update.Set(mapi.PrIcalOriginal, revised)
	}
	if err := st.ModifyMessageProperties(id, update); err != nil {
		return ReleaseResult{}, err
	}
	return ReleaseResult{Released: true, Series: false, Reason: "released"}, nil
}

func cancelSeriesOccurrence(st *objectstore.Store, id int64, raw []byte, occStart time.Time) (ReleaseResult, error) {
	updated, ok := oxcical.CancelInstance(raw, occStart.UTC())
	if !ok {
		return ReleaseResult{Released: false, Series: true, Reason: "already_cancelled"}, nil
	}
	update := mapi.PropertyValues{{Tag: mapi.PrIcalOriginal, Value: updated}}
	if err := st.ModifyMessageProperties(id, update); err != nil {
		return ReleaseResult{}, err
	}
	return ReleaseResult{Released: true, Series: true, Reason: "released_occurrence"}, nil
}

func hasBusyOverlap(st *objectstore.Store, start, end time.Time) (bool, error) {
	occs, err := scanRoomOccurrences(st, start.Add(-1*time.Minute), end.Add(1*time.Minute))
	if err != nil {
		return false, err
	}
	for i := range occs {
		if occs[i].start.Before(end) && occs[i].end.After(start) {
			return true, nil
		}
	}
	return false, nil
}

func findEventByICalUID(st *objectstore.Store, icalUID string) (int64, bool) {
	uid := strings.TrimSpace(icalUID)
	if uid == "" {
		return 0, false
	}
	uidTag := namedTag(st, mapi.NameICalUID, mapi.PtUnicode)
	if uidTag != 0 {
		id, found, err := st.FindObjectByProperty(int64(mapi.PrivateFIDCalendar), uidTag, uid)
		if err == nil && found {
			return id, true
		}
	}
	goidTag := namedTag(st, mapi.NameGlobalObjectId, mapi.PtBinary)
	if goidTag == 0 {
		return 0, false
	}
	for _, goid := range oxcical.GlobalObjectIDForms(uid) {
		id, found, err := st.FindObjectByProperty(int64(mapi.PrivateFIDCalendar), goidTag, goid)
		if err == nil && found {
			return id, true
		}
	}
	return 0, false
}

func buildBookNowICal(uid, roomEmail, subject, orgEmail, orgName string, start, end, stamp time.Time) []byte {
	lines := []string{
		"BEGIN:VCALENDAR",
		"VERSION:2.0",
		"PRODID:-//hermEX//roomkiosk//EN",
		"CALSCALE:GREGORIAN",
		"BEGIN:VEVENT",
		"UID:" + uid,
		"DTSTAMP:" + stamp.UTC().Format("20060102T150405Z"),
		"DTSTART:" + start.UTC().Format("20060102T150405Z"),
		"DTEND:" + end.UTC().Format("20060102T150405Z"),
		"SUMMARY:" + escapeICalText(subject),
		"CLASS:PUBLIC",
		"X-MICROSOFT-CDO-BUSYSTATUS:BUSY",
		"ATTENDEE;CN=" + escapeICalParam(roomEmail) + ":mailto:" + roomEmail,
	}
	if orgEmail != "" {
		cn := escapeICalParam(nonEmpty(orgName, orgEmail))
		lines = append(lines, "ORGANIZER;CN="+cn+":mailto:"+orgEmail)
	}
	lines = append(lines, "END:VEVENT", "END:VCALENDAR", "")
	return []byte(strings.Join(lines, "\r\n"))
}

func replaceICalDTEnd(raw []byte, newEnd time.Time) ([]byte, bool) {
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	replaced := false
	formatted := "DTEND:" + newEnd.UTC().Format("20060102T150405Z")
	for i := range lines {
		if strings.HasPrefix(strings.ToUpper(lines[i]), "DTEND") {
			lines[i] = formatted
			replaced = true
			break
		}
	}
	if !replaced {
		return nil, false
	}
	return []byte(strings.Join(lines, "\r\n")), true
}

func ensureNamedTag(st *objectstore.Store, name mapi.PropertyName, typ mapi.PropType) mapi.PropTag {
	ids, err := st.GetNamedPropIDs(true, []mapi.PropertyName{name})
	if err != nil || len(ids) != 1 || ids[0] == 0 {
		return 0
	}
	return mapi.MakeTag(ids[0], typ)
}

func newKioskUID() string {
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("kiosk-%d@hermex", time.Now().UnixNano())
	}
	return "kiosk-" + hex.EncodeToString(buf) + "@hermex"
}

func escapeICalText(s string) string {
	r := strings.NewReplacer("\\", "\\\\", "\r", " ", "\n", "\\n", ",", "\\,", ";", "\\;")
	return r.Replace(strings.TrimSpace(s))
}

func escapeICalParam(s string) string {
	r := strings.NewReplacer("\r", " ", "\n", " ", ";", " ", ":", " ", "\"", "")
	return r.Replace(strings.TrimSpace(s))
}
