package activesync

import (
	"context"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/ews"
	"hermex/internal/federation"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
	"hermex/internal/wbxml"
)

// freeBusyPerms mirrors the EWS GetUserAvailability gate: a non-owner sees a
// target's busy blocks only with a free/busy or read-any right on that calendar.
// Without it the data is denied (an Availability status saying so), never shown
// as an all-free string.
const freeBusyPerms = mapi.FrightsFreeBusySimple | mapi.FrightsFreeBusyDetailed | mapi.FrightsReadAny

// mergedFreeBusySlot is the fixed interval each MergedFreeBusy digit covers
// (MS-ASCMD 2.2.3.107: every digit is one 30-minute slot).
const mergedFreeBusySlot = 30 * time.Minute

// Availability child Status values (MS-ASCMD 2.2.3.177.12).
const (
	availStatusSuccess = 1   // free/busy data was retrieved
	availStatusNoData  = 163 // could not be retrieved (no readable mailbox or no permission)
)

// Availability window bounds (MS-ASCMD EndTime (ResolveRecipients) and its
// Appendix A note): an absent EndTime means seven days after StartTime, and a
// window shorter than 30 minutes or longer than 42 days is refused.
const (
	availDefaultSpan = 7 * 24 * time.Hour
	availMinSpan     = 30 * time.Minute
	availMaxSpan     = 42 * 24 * time.Hour
)

// availabilityWindow is the free/busy span an Availability request asks for. ok
// is false when Availability was not requested or the window is refused; invalid
// is set when it was requested but refused, which fails the whole command.
type availabilityWindow struct {
	start, end time.Time
	ok         bool
	invalid    bool
}

// parseAvailability reads an Options>Availability request: the StartTime and
// EndTime bounding the free/busy window. No Availability element is no request.
// A StartTime that is missing or unreadable (parseEASTime yields 0), an EndTime
// sent but unreadable, or a span outside availMinSpan..availMaxSpan is invalid.
func parseAvailability(options *wbxml.Node) availabilityWindow {
	avail := options.Child(wbxml.RRAvailability)
	if avail == nil {
		return availabilityWindow{}
	}
	startSec := parseEASTime(avail.ChildText(wbxml.RRStartTime))
	if startSec == 0 {
		return availabilityWindow{invalid: true}
	}
	start := time.Unix(startSec, 0).UTC()
	end := start.Add(availDefaultSpan)
	if raw := avail.ChildText(wbxml.RREndTime); raw != "" {
		endSec := parseEASTime(raw)
		if endSec == 0 {
			return availabilityWindow{invalid: true}
		}
		end = time.Unix(endSec, 0).UTC()
	}
	if span := end.Sub(start); span < availMinSpan || span > availMaxSpan {
		return availabilityWindow{invalid: true}
	}
	return availabilityWindow{start: start, end: end, ok: true}
}

func availabilityNodeWithBridge(bridge *podbridge.Client, e directory.GALEntry, win availabilityWindow, sess *session) *wbxml.Node {
	return availabilityNodeWithFed(bridge, nil, e, win, sess)
}

func availabilityNodeWithFed(bridge *podbridge.Client, fed *federation.Service, e directory.GALEntry, win availabilityWindow, sess *session) *wbxml.Node {
	var (
		mfb string
		ok  bool
	)
	if bridge != nil {
		if nodeID, remote := bridge.ResolveUserRemote(e.Address); remote {
			mfb, ok = remoteMergedFreeBusy(bridge, nodeID, e, win, sess)
		} else {
			mfb, ok = mergedFreeBusy(e, win, sess)
		}
	} else {
		mfb, ok = mergedFreeBusy(e, win, sess)
	}
	if !ok && fed != nil {
		mfb, ok = federatedMergedFreeBusy(fed, e.Address, win, sess)
	}
	if !ok {
		return wbxml.Elem(wbxml.RRAvailability, wbxml.Str(wbxml.RRStatus, strconv.Itoa(availStatusNoData)))
	}
	return wbxml.Elem(wbxml.RRAvailability,
		wbxml.Str(wbxml.RRStatus, strconv.Itoa(availStatusSuccess)),
		wbxml.Str(wbxml.RRMergedFreeBusy, mfb))
}

func federatedMergedFreeBusy(fed *federation.Service, addr string, win availabilityWindow, sess *session) (string, bool) {
	if fed == nil || addr == "" {
		return "", false
	}
	res := fed.QueryOutbound(context.Background(), federation.QueryRequest{
		Caller:   sess.user,
		Target:   addr,
		Start:    win.start,
		End:      win.end,
		Protocol: "activesync",
	})
	if !res.Allowed {
		return "", false
	}
	events := make([]ews.CalendarEvent, 0, len(res.Events))
	for _, ev := range res.Events {
		events = append(events, ews.CalendarEvent{
			StartTime: ev.StartTime,
			EndTime:   ev.EndTime,
			BusyType:  ev.BusyType,
			Status:    ev.Status,
		})
	}
	return quantizeFreeBusy(win.start, win.end, events), true
}

func remoteMergedFreeBusy(bridge *podbridge.Client, nodeID int, e directory.GALEntry, win availabilityWindow, sess *session) (string, bool) {
	if e.StorePath == "" {
		return "", false
	}
	resp, err := bridge.QueryFreeBusy(context.Background(), nodeID, podbridge.FreeBusyReq{
		Caller:    sess.user,
		Target:    e.Address,
		Start:     win.start,
		End:       win.end,
		SkipPerms: strings.EqualFold(e.Address, sess.user),
	})
	if err != nil || !resp.Allowed {
		return "", false
	}
	events := make([]ews.CalendarEvent, 0, len(resp.Events))
	for _, ev := range resp.Events {
		events = append(events, ews.CalendarEvent{
			StartTime: ev.StartTime,
			EndTime:   ev.EndTime,
			BusyType:  ev.BusyType,
			Status:    ev.Status,
		})
	}
	return quantizeFreeBusy(win.start, win.end, events), true
}

// mergedFreeBusy computes the recipient's MergedFreeBusy string over the window,
// applying the free/busy permission gate. ok is false when the recipient has no
// local mailbox, the calendar cannot be read, or the caller is not entitled to
// the target's free/busy: in every such case the data is withheld (the caller
// learns nothing about the target's calendar), never returned as all-free (OWASP
// A01).
func mergedFreeBusy(e directory.GALEntry, win availabilityWindow, sess *session) (mfb string, ok bool) {
	if e.StorePath == "" {
		return "", false // an external contact has no local calendar to read
	}
	st, err := objectstore.OpenExisting(e.StorePath)
	if err != nil {
		return "", false
	}
	// A store that does not close cleanly may not have read consistently.
	defer func() {
		if err := st.Close(); err != nil {
			mfb, ok = "", false
		}
	}()

	owner := strings.EqualFold(e.Address, sess.user) || e.StorePath == sess.mailbox
	if !owner {
		perm, err := st.ResolvePermission(int64(mapi.PrivateFIDCalendar), sess.user)
		if err != nil || perm&freeBusyPerms == 0 {
			return "", false
		}
	}

	// MergedFreeBusy carries only the per-slot status, no subject or location, so
	// the detailed view is never needed.
	events, err := ews.CalendarFreeBusy(st, win.start, win.end, false)
	if err != nil {
		return "", false
	}
	return quantizeFreeBusy(win.start, win.end, events), true
}

// quantizeFreeBusy renders busy blocks as a MergedFreeBusy string: one digit per
// 30-minute slot from start to end (the slot count rounded up), each digit the
// highest-priority status of any event overlapping that slot, Free 0 < Tentative
// 1 < Busy 2 < OOF 3. Per MS-ASCMD 2.2.3.107 the higher digit wins within a slot,
// so an event covering only part of a slot still claims the whole slot.
func quantizeFreeBusy(start, end time.Time, events []ews.CalendarEvent) string {
	total := end.Sub(start)
	if total <= 0 {
		return ""
	}
	slots := int(total / mergedFreeBusySlot)
	if total%mergedFreeBusySlot != 0 {
		slots++
	}
	digits := make([]byte, slots)
	for i := range digits {
		digits[i] = '0'
	}
	for _, ev := range events {
		markBusySlots(digits, start, ev)
	}
	return string(digits)
}

// markBusySlots raises every slot one event overlaps to that event's digit. A free
// event, or one whose times do not parse, marks nothing.
func markBusySlots(digits []byte, start time.Time, ev ews.CalendarEvent) {
	d := busyDigit(ev.BusyType)
	if d == '0' {
		return
	}
	evStart, err1 := time.Parse(time.RFC3339, ev.StartTime)
	evEnd, err2 := time.Parse(time.RFC3339, ev.EndTime)
	if err1 != nil || err2 != nil {
		return
	}
	for i := range digits {
		slotStart := start.Add(time.Duration(i) * mergedFreeBusySlot)
		slotEnd := slotStart.Add(mergedFreeBusySlot)
		if evStart.Before(slotEnd) && evEnd.After(slotStart) && d > digits[i] {
			digits[i] = d
		}
	}
}

// busyDigit maps a CalendarFreeBusy BusyType to its MergedFreeBusy digit.
func busyDigit(busyType string) byte {
	switch busyType {
	case "Tentative":
		return '1'
	case "Busy":
		return '2'
	case "OOF":
		return '3'
	default:
		return '0'
	}
}
