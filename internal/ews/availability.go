package ews

import (
	"context"
	"encoding/xml"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcfg"
	"hermex/internal/oxcical"
	"hermex/internal/podbridge"

	"hermex/internal/logging"
)

// --- request types ---
//
// Element names are matched on their local name only (Go ignores the namespace
// when a struct tag carries none), so the t:/m: prefixes the client sends do not
// need spelling out here.

type getUserAvailabilityRequest struct {
	TimeZone         *ewsSerializableTZ `xml:"TimeZone"`
	MailboxDataArray struct {
		Items []mailboxData `xml:"MailboxData"`
	} `xml:"MailboxDataArray"`
	FreeBusyViewOptions    *freeBusyViewOptions    `xml:"FreeBusyViewOptions"`
	SuggestionsViewOptions *suggestionsViewOptions `xml:"SuggestionsViewOptions"`
}

type timeWindow struct {
	StartTime string `xml:"StartTime"`
	EndTime   string `xml:"EndTime"`
}

type mailboxData struct {
	Email struct {
		Address string `xml:"Address"`
	} `xml:"Email"`
}

type freeBusyViewOptions struct {
	TimeWindow                      timeWindow `xml:"TimeWindow"`
	MergedFreeBusyIntervalInMinutes int        `xml:"MergedFreeBusyIntervalInMinutes"`
	// RequestedView is parsed but ignored: the reference derives the detail level
	// from the caller's calendar permission, never from the requested view.
	RequestedView string `xml:"RequestedView"`
}

// --- response types ---
//
// The root sets the messages namespace as the default; unqualified children
// inherit it (matching the reference's XMLDUMPM). The free/busy view's leaves
// switch to the types namespace, and everything under CalendarEventArray inherits
// types in turn.

type getUserAvailabilityResponse struct {
	XMLName             xml.Name             `xml:"http://schemas.microsoft.com/exchange/services/2006/messages GetUserAvailabilityResponse"`
	Responses           []freeBusyResponse   `xml:"FreeBusyResponseArray>FreeBusyResponse,omitempty"`
	SuggestionsResponse *suggestionsResponse `xml:"SuggestionsResponse,omitempty"`
}

type freeBusyResponse struct {
	ResponseMessage availResponseMessage `xml:"ResponseMessage"`
	FreeBusyView    *freeBusyView        `xml:"FreeBusyView,omitempty"`
}

type availResponseMessage struct {
	ResponseClass string `xml:"ResponseClass,attr"`
	ResponseCode  string `xml:"ResponseCode"`
}

type freeBusyView struct {
	ViewType       string              `xml:"http://schemas.microsoft.com/exchange/services/2006/types FreeBusyViewType"`
	MergedFreeBusy string              `xml:"http://schemas.microsoft.com/exchange/services/2006/types MergedFreeBusy,omitempty"`
	Events         *calendarEventArray `xml:"http://schemas.microsoft.com/exchange/services/2006/types CalendarEventArray"`
	WorkingHours   *ewsWorkingHours    `xml:"http://schemas.microsoft.com/exchange/services/2006/types WorkingHours,omitempty"`
}

type ewsWorkingHours struct {
	TimeZone           ewsSerializableTZ  `xml:"TimeZone"`
	WorkingPeriodArray []ewsWorkingPeriod `xml:"WorkingPeriodArray>WorkingPeriod"`
}

type ewsSerializableTZ struct {
	Bias         int                   `xml:"Bias"`
	StandardTime ewsSerializableTZTime `xml:"StandardTime"`
	DaylightTime ewsSerializableTZTime `xml:"DaylightTime"`
}

type ewsSerializableTZTime struct {
	Bias      int    `xml:"Bias"`
	Time      string `xml:"Time"`
	DayOrder  int    `xml:"DayOrder"`
	Month     int    `xml:"Month"`
	DayOfWeek string `xml:"DayOfWeek"`
}

type ewsWorkingPeriod struct {
	DayOfWeek          string `xml:"DayOfWeek"`
	StartTimeInMinutes int    `xml:"StartTimeInMinutes"`
	EndTimeInMinutes   int    `xml:"EndTimeInMinutes"`
}

type calendarEventArray struct {
	Events []CalendarEvent `xml:"CalendarEvent"`
}

// CalendarEvent is one busy block in a free/busy view; StartTime and EndTime are
// RFC3339 UTC. Exported so webmail can reuse CalendarFreeBusy without duplicating
// the calendar read.
type CalendarEvent struct {
	StartTime string `xml:"StartTime"`
	EndTime   string `xml:"EndTime"`
	BusyType  string `xml:"BusyType"`
	// Status is the numeric PidLidBusyStatus the BusyType was rendered from. It
	// is not marshalled: EWS carries the name, and a Go caller needs the value to
	// decide whether the block occupies the attendee.
	Status  int32                 `xml:"-"`
	Details *calendarEventDetails `xml:"CalendarEventDetails,omitempty"`
}

type calendarEventDetails struct {
	Subject       string `xml:"Subject,omitempty"`
	Location      string `xml:"Location,omitempty"`
	IsMeeting     bool   `xml:"IsMeeting"`
	IsRecurring   bool   `xml:"IsRecurring"`
	IsException   bool   `xml:"IsException"`
	IsReminderSet bool   `xml:"IsReminderSet"`
	IsPrivate     bool   `xml:"IsPrivate"`
}

// freeBusyPerms is the rights mask that grants any free/busy visibility; a zero
// intersection means the caller may not read the target's free/busy at all.
const freeBusyPerms = mapi.FrightsFreeBusySimple | mapi.FrightsFreeBusyDetailed | mapi.FrightsReadAny

// freeBusyDetailPerms is the subset of free/busy rights that additionally grant
// the appointment detail (subject/location) shown in a "Detailed" view.
const freeBusyDetailPerms = mapi.FrightsFreeBusyDetailed | mapi.FrightsReadAny

// --- handler ---

// handleGetUserAvailability answers GetUserAvailability (MS-OXWSAVAIL): for each
// requested mailbox it returns the appointments overlapping the time window as a
// free/busy view, gated by the caller's permission on the target's calendar. Like
// the reference it reports per-mailbox failures (no permission, unknown user)
// through the response array rather than failing the whole request; only a missing
// view-options or time-zone element is a request-level fault.
func (s *Server) handleGetUserAvailability(w http.ResponseWriter, inner []byte, sess *session) {
	var req getUserAvailabilityRequest
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "GetUserAvailability: invalid request", err)
		return
	}
	if req.FreeBusyViewOptions == nil && req.SuggestionsViewOptions == nil {
		writeSOAPFault(w, "ErrorInvalidFreeBusyViewType", "GetUserAvailability: FreeBusyViewOptions or SuggestionsViewOptions is required")
		return
	}

	items := req.MailboxDataArray.Items
	if max := maxFreeBusyTargets(); len(items) > max {
		s.logTruncatedAvailability(sess, len(items), max)
		items = items[:max]
	}

	if req.TimeZone == nil {
		writeResponse(w, errorEveryMailbox(len(items), "ErrorTimeZone"))
		return
	}

	resp := getUserAvailabilityResponse{}
	if req.FreeBusyViewOptions != nil {
		fbList, ok := s.computeAvailabilityResponses(w, sess, items, req)
		if !ok {
			return
		}
		resp.Responses = fbList
	}
	if req.SuggestionsViewOptions != nil {
		suggResp, ok := s.buildSuggestionsResponse(w, sess, items, req.TimeZone, req.SuggestionsViewOptions)
		if !ok {
			return
		}
		resp.SuggestionsResponse = suggResp
	}
	writeResponse(w, resp)
}

func (s *Server) computeAvailabilityResponses(w http.ResponseWriter, sess *session, items []mailboxData, req getUserAvailabilityRequest) ([]freeBusyResponse, bool) {
	windowStart, okS := parseAvailabilityTimeWithTZ(req.FreeBusyViewOptions.TimeWindow.StartTime, req.TimeZone)
	windowEnd, okE := parseAvailabilityTimeWithTZ(req.FreeBusyViewOptions.TimeWindow.EndTime, req.TimeZone)
	if !okS || !okE {
		writeSOAPFault(w, "ErrorInvalidRequest", "GetUserAvailability: malformed TimeWindow")
		return nil, false
	}
	if code := timeWindowError(windowStart, windowEnd); code != "" {
		writeResponse(w, errorEveryMailbox(len(items), code))
		return nil, false
	}
	intervalMin := clampMergedInterval(req.FreeBusyViewOptions.MergedFreeBusyIntervalInMinutes)
	out := make([]freeBusyResponse, 0, len(items))
	for _, md := range items {
		out = append(out, s.freeBusyForTarget(sess, md.Email.Address, windowStart, windowEnd, intervalMin))
	}
	return out, true
}

func clampMergedInterval(raw int) int {
	if raw == 0 {
		return 30
	}
	if raw < 5 {
		return 5
	}
	if raw > 1440 {
		return 1440
	}
	return raw
}

// freeBusyForTarget computes one mailbox's free/busy response. The caller's detail
// level follows the reference: the mailbox owner querying their own calendar always
// gets the detailed view (the reference passes a null actor, granting it implicitly),
// while another caller is held to the free/busy rights granted on the target's
// calendar, none of those rights means the data is denied, not shown as all-free.
func (s *Server) freeBusyForTarget(sess *session, email string, windowStart, windowEnd time.Time, intervalMin int) freeBusyResponse {
	targetPath, ok := s.accounts.Resolve(email)
	if !ok {
		return s.federatedFreeBusyForTarget(sess.user, email, windowStart, windowEnd, intervalMin, "ErrorMailRecipientNotFound")
	}
	if reach, err := directory.MayReach(s.accounts, sess.user, email); err != nil || !reach {
		if err != nil {
			return errorFreeBusy("ErrorFreeBusyGenerationFailed")
		}
		return s.federatedFreeBusyForTarget(sess.user, email, windowStart, windowEnd, intervalMin, "ErrorFreeBusyGenerationFailed")
	}
	owner := strings.EqualFold(email, sess.user) || targetPath == sess.mailbox
	if nodeID, remote := s.remoteUserNode(email); remote {
		return s.remoteFreeBusyForTarget(nodeID, sess.user, email, windowStart, windowEnd, intervalMin, owner)
	}
	return localFreeBusyForTarget(s.accounts, email, sess.user, targetPath, windowStart, windowEnd, intervalMin, owner)
}

func localFreeBusyForTarget(accounts directory.Accounts, email, caller, targetPath string, windowStart, windowEnd time.Time, intervalMin int, owner bool) freeBusyResponse {
	st, err := objectstore.OpenExisting(targetPath)
	if err != nil {
		return errorFreeBusy("ErrorFreeBusyGenerationFailed")
	}
	defer closeStore(st)

	detailed, code := resolveFreeBusyDetail(st, caller, owner)
	if code != "" {
		return errorFreeBusy(code)
	}

	events, err := CalendarFreeBusy(st, windowStart, windowEnd, detailed)
	if err != nil {
		return errorFreeBusy("ErrorFreeBusyGenerationFailed")
	}
	canPrivate := canViewPrivateAvailability(st, accounts, caller, owner)
	maskPrivateEvents(events, canPrivate)
	viewType := "FreeBusy"
	if detailed || len(events) == 0 {
		viewType = "Detailed"
	}
	return freeBusyResponse{
		ResponseMessage: availResponseMessage{ResponseClass: "Success", ResponseCode: "NoError"},
		FreeBusyView: &freeBusyView{
			ViewType:       viewType,
			MergedFreeBusy: buildMergedFreeBusy(events, windowStart, windowEnd, intervalMin),
			Events:         &calendarEventArray{Events: events},
			WorkingHours:   buildEWSWorkingHoursFromStore(accounts, email, st, windowStart),
		},
	}
}

func resolveFreeBusyDetail(st *objectstore.Store, caller string, owner bool) (bool, string) {
	if owner {
		return true, ""
	}
	perm, err := st.ResolvePermission(int64(mapi.PrivateFIDCalendar), caller)
	if err != nil || perm&freeBusyPerms == 0 {
		return false, "ErrorFreeBusyGenerationFailed"
	}
	return perm&freeBusyDetailPerms != 0, ""
}

func (s *Server) remoteFreeBusyForTarget(nodeID int, caller, email string, windowStart, windowEnd time.Time, intervalMin int, owner bool) freeBusyResponse {
	resp, err := s.Bridge.QueryFreeBusy(context.Background(), nodeID, podbridge.FreeBusyReq{
		Caller: caller, Target: email, Start: windowStart, End: windowEnd,
		Detailed: true, SkipPerms: owner,
	})
	if err != nil || !resp.Allowed {
		return errorFreeBusy("ErrorFreeBusyGenerationFailed")
	}
	events := convertRemoteFreeBusyEvents(resp.Events)
	canPrivate := owner
	if !canPrivate {
		if targetPath, ok := s.accounts.Resolve(email); ok {
			if localSt, openErr := objectstore.OpenExisting(targetPath); openErr == nil {
				canPrivate = canViewPrivateAvailability(localSt, s.accounts, caller, owner)
				closeStore(localSt)
			}
		}
	}
	maskPrivateEvents(events, canPrivate)
	viewType := "FreeBusy"
	if owner || len(resp.Events) == 0 || hasRemoteEventDetails(resp.Events) {
		viewType = "Detailed"
	}
	return freeBusyResponse{
		ResponseMessage: availResponseMessage{ResponseClass: "Success", ResponseCode: "NoError"},
		FreeBusyView: &freeBusyView{
			ViewType:       viewType,
			MergedFreeBusy: buildMergedFreeBusy(events, windowStart, windowEnd, intervalMin),
			Events:         &calendarEventArray{Events: events},
			WorkingHours:   buildEWSWorkingHoursFromBridge(s.accounts, email, resp.WorkingHours, windowStart),
		},
	}
}

func convertRemoteFreeBusyEvents(in []podbridge.FreeBusyEvent) []CalendarEvent {
	events := make([]CalendarEvent, 0, len(in))
	for _, ev := range in {
		ce := CalendarEvent{StartTime: ev.StartTime, EndTime: ev.EndTime, BusyType: ev.BusyType, Status: ev.Status}
		if ev.Details != nil {
			ce.Details = &calendarEventDetails{
				Subject: ev.Details.Subject, Location: ev.Details.Location,
				IsMeeting: ev.Details.IsMeeting, IsRecurring: ev.Details.IsRecurring,
				IsException: ev.Details.IsException, IsReminderSet: ev.Details.IsReminderSet,
				IsPrivate: ev.Details.IsPrivate,
			}
		}
		events = append(events, ce)
	}
	return events
}

func hasRemoteEventDetails(in []podbridge.FreeBusyEvent) bool {
	for i := range in {
		if in[i].Details != nil {
			return true
		}
	}
	return false
}

// CalendarFreeBusy enumerates the target's calendar for appointments overlapping
// the window. A recurring series is reported as the occurrences it places in the
// window, not as its master, whose stored start/end describe only the first
// instance. Detail fields
// are attached only when the caller is entitled to the detailed view.
func CalendarFreeBusy(st *objectstore.Store, windowStart, windowEnd time.Time, detailed bool) ([]CalendarEvent, error) {
	ids, err := st.GetNamedPropIDs(false, []mapi.PropertyName{
		mapi.NameAppointmentStartWhole,
		mapi.NameAppointmentEndWhole,
		mapi.NameBusyStatus,
		mapi.NameRecurring,
		mapi.NameAppointmentLocation,
		mapi.NameReminderSet,
	})
	if err != nil {
		return nil, err
	}
	startTag := namedTag(ids[0], mapi.PtSysTime)
	endTag := namedTag(ids[1], mapi.PtSysTime)
	busyTag := namedTag(ids[2], mapi.PtLong)
	recurTag := namedTag(ids[3], mapi.PtBoolean)
	locTag := namedTag(ids[4], mapi.PtUnicode)
	reminderTag := namedTag(ids[5], mapi.PtBoolean)

	// A mailbox that has never stored an appointment has no start/end named id and
	// thus no appointments to report.
	if startTag == 0 || endTag == 0 {
		return nil, nil
	}

	// Calendar items are created with CreateMessage and never enter the IMAP index,
	// so they are read from the object store directly (ListMessages would miss them).
	//
	// The window is applied by the STORE. Listing the whole calendar and reading
	// each object's properties back costs one query per appointment, and a free/busy
	// request repeats that for every attendee, so the cost is the folder's size
	// times the attendee count rather than the size of the answer. The store's
	// predicate is deliberately wider than the overlap test below, which is kept
	// exactly as it was.
	objs, err := st.ListFolderObjectsInWindow(int64(mapi.PrivateFIDCalendar), startTag, endTag, windowStart, windowEnd)
	if err != nil {
		return nil, err
	}
	var events []CalendarEvent
	for _, obj := range objs {
		pv, err := st.GetMessageProperties(obj.ID, startTag, endTag, busyTag, recurTag, locTag, reminderTag, mapi.PrSubject, mapi.PrSensitivity)
		if err != nil {
			continue
		}
		start, end, ok := appointmentWindow(pv, startTag, endTag, recurTag, windowStart, windowEnd)
		if !ok {
			continue
		}
		status := longVal(pv, busyTag)
		ev := CalendarEvent{
			StartTime: start.UTC().Format(time.RFC3339),
			EndTime:   end.UTC().Format(time.RFC3339),
			BusyType:  busyTypeName(status),
			Status:    status,
		}
		if detailed {
			ev.Details = &calendarEventDetails{
				Subject:       strVal(pv, mapi.PrSubject),
				Location:      strVal(pv, locTag),
				IsReminderSet: boolVal(pv, reminderTag),
				IsPrivate:     longVal(pv, mapi.PrSensitivity) >= 2,
			}
		}
		events = append(events, ev)
	}
	series, err := seriesFreeBusy(st, recurTag, windowStart, windowEnd, detailed)
	if err != nil {
		return nil, err
	}
	return append(events, series...), nil
}

// seriesFreeBusy reports every occurrence of the calendar's recurring series that
// overlaps the window. A series master carries its first instance's span, so it is
// found by its recurring flag rather than by the window, and expanded with each
// exception's own busy status, subject, location and reminder.
func seriesFreeBusy(st *objectstore.Store, recurTag mapi.PropTag, windowStart, windowEnd time.Time, detailed bool) ([]CalendarEvent, error) {
	if recurTag == 0 {
		return nil, nil
	}
	masters, err := st.ListFolderObjectsWithFlag(int64(mapi.PrivateFIDCalendar), recurTag)
	if err != nil {
		return nil, err
	}
	var events []CalendarEvent
	for _, obj := range masters {
		msg, err := st.OpenMessage(obj.ID)
		if err != nil {
			return nil, err
		}
		occ, ok, err := oxcical.SeriesOccurrences(msg, oxcical.Options{Resolver: st.GetNamedPropIDs}, windowStart, windowEnd)
		if err != nil {
			return nil, err
		}
		if !ok {
			st.LogSwallowedError("ews.freebusy-series", fmt.Errorf("recurring object %d does not expand as a series", obj.ID))
			continue
		}
		for _, o := range occ {
			events = append(events, occurrenceEvent(o, detailed))
		}
	}
	return events, nil
}

// occurrenceEvent renders one series occurrence as a free/busy event.
func occurrenceEvent(o oxcical.Occurrence, detailed bool) CalendarEvent {
	ev := CalendarEvent{
		StartTime: o.Start.UTC().Format(time.RFC3339),
		EndTime:   o.End.UTC().Format(time.RFC3339),
		BusyType:  busyTypeName(o.BusyStatus),
		Status:    o.BusyStatus,
	}
	if detailed {
		ev.Details = &calendarEventDetails{
			Subject:       o.Subject,
			Location:      o.Location,
			IsRecurring:   true,
			IsException:   o.Exception,
			IsReminderSet: o.ReminderSet,
			IsPrivate:     o.IsPrivate,
		}
	}
	return ev
}

// appointmentWindow reports whether one appointment belongs in the free/busy
// answer, and its span. A recurring master is left to seriesFreeBusy, which
// expands it. The test is overlap, not containment: an appointment that starts
// before the window and ends after it still occupies the whole window and must
// appear.
func appointmentWindow(pv mapi.PropertyValues, startTag, endTag, recurTag mapi.PropTag,
	windowStart, windowEnd time.Time) (start, end time.Time, ok bool) {
	start, ok1 := ntTimeVal(pv, startTag)
	end, ok2 := ntTimeVal(pv, endTag)
	if !ok1 || !ok2 {
		return time.Time{}, time.Time{}, false
	}
	if boolVal(pv, recurTag) {
		return time.Time{}, time.Time{}, false
	}
	if !start.Before(windowEnd) || !end.After(windowStart) {
		return time.Time{}, time.Time{}, false
	}
	return start, end, true
}

// --- helpers ---

// errorFreeBusy builds a per-mailbox error response carrying only the response
// message (no free/busy view), as the reference does on a per-mailbox failure.
func errorFreeBusy(code string) freeBusyResponse {
	return freeBusyResponse{ResponseMessage: availResponseMessage{ResponseClass: "Error", ResponseCode: code}}
}

// errorEveryMailbox answers every requested mailbox with the same error, keeping
// the response array paired with the request.
func errorEveryMailbox(n int, code string) getUserAvailabilityResponse {
	resp := getUserAvailabilityResponse{}
	for range n {
		resp.Responses = append(resp.Responses, errorFreeBusy(code))
	}
	return resp
}

// MaxAvailabilityWindow is the largest free/busy window served, the 42-day
// default limit the EWS ResponseCode reference gives for
// ErrorTimeIntervalTooBig. GetUserAvailability and the webmail free/busy
// endpoint both scan calendars over it, so both apply this one limit.
const MaxAvailabilityWindow = 42 * 24 * time.Hour

// timeWindowError reports the response code for a TimeWindow the request may not
// ask for, or "" when the window is served: an end before the start is
// ErrorInvalidTimeInterval, a span over MaxAvailabilityWindow is
// ErrorTimeIntervalTooBig.
func timeWindowError(start, end time.Time) string {
	switch {
	case end.Before(start):
		return "ErrorInvalidTimeInterval"
	case end.Sub(start) > MaxAvailabilityWindow:
		return "ErrorTimeIntervalTooBig"
	}
	return ""
}

// busyTypeName maps a PidLidBusyStatus value to its LegacyFreeBusyType string. The
// reference clamps an absent or out-of-range status to 0 (Free); this mirrors that.
func busyTypeName(status int32) string {
	switch status {
	case 1:
		return "Tentative"
	case 2:
		return "Busy"
	case 3:
		return "OOF"
	case 4:
		return "WorkingElsewhere"
	default:
		return "Free"
	}
}

// parseAvailabilityTime parses an EWS xs:dateTime. A value carrying an explicit
// offset (Z or ±hh:mm) is honoured; an offset-less local value is read as UTC,
// the documented v1 simplification (the request TimeZone bias is not applied).
func parseAvailabilityTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC(), true
	}
	if t, err := time.Parse("2006-01-02T15:04:05", s); err == nil {
		return t.UTC(), true
	}
	return time.Time{}, false
}

// namedTag combines a resolved named-property id with its type into a full
// proptag, or 0 when the name was never allocated in this mailbox.
func namedTag(id uint16, typ mapi.PropType) mapi.PropTag {
	if id == 0 {
		return 0
	}
	return mapi.PropTag(uint32(id)<<16 | uint32(typ))
}

// ntTimeVal reads a PtSysTime property as a UTC time (ok false when absent).
func ntTimeVal(pv mapi.PropertyValues, tag mapi.PropTag) (time.Time, bool) {
	if tag == 0 {
		return time.Time{}, false
	}
	if v, ok := pv.Get(tag); ok {
		if nt, ok := v.(uint64); ok {
			return mapi.NTTimeToUnix(nt).UTC(), true
		}
	}
	return time.Time{}, false
}

// longVal reads a PtLong property (0 when absent).
func longVal(pv mapi.PropertyValues, tag mapi.PropTag) int32 {
	if tag == 0 {
		return 0
	}
	if v, ok := pv.Get(tag); ok {
		if n, ok := v.(int32); ok {
			return n
		}
	}
	return 0
}

// boolVal reads a PtBoolean property (false when absent).
func boolVal(pv mapi.PropertyValues, tag mapi.PropTag) bool {
	if tag == 0 {
		return false
	}
	if v, ok := pv.Get(tag); ok {
		if b, ok := v.(bool); ok {
			return b
		}
	}
	return false
}

// strVal reads a PtUnicode property ("" when absent).
func strVal(pv mapi.PropertyValues, tag mapi.PropTag) string {
	if tag == 0 {
		return ""
	}
	if v, ok := pv.Get(tag); ok {
		if str, ok := v.(string); ok {
			return str
		}
	}
	return ""
}

// logTruncatedAvailability records that a request asked for more mailboxes than the
// cap allows. Without it the operator sees a normal-looking response and no sign
// that the cap is biting, which is the only signal that a client is misbehaving or
// that the limit is set too low.
func (s *Server) logTruncatedAvailability(sess *session, asked, allowed int) {
	if s.Logger == nil {
		return
	}
	s.Logger.Warn(logging.EWS, "availability.truncated", logging.Fields{
		"user": sess.user, "asked": asked, "allowed": allowed,
	})
}

func maskPrivateEvents(events []CalendarEvent, canViewPrivate bool) {
	if canViewPrivate {
		return
	}
	for i := range events {
		if events[i].Details != nil && events[i].Details.IsPrivate {
			events[i].Details.Subject = ""
			events[i].Details.Location = ""
		}
	}
}

func buildMergedFreeBusy(events []CalendarEvent, windowStart, windowEnd time.Time, intervalMin int) string {
	step := time.Duration(intervalMin) * time.Minute
	spans := parseEventSpans(events)
	var b []byte
	for cur := windowStart; cur.Before(windowEnd) && len(b) < 25000; cur = cur.Add(step) {
		slotEnd := cur.Add(step)
		if slotEnd.After(windowEnd) {
			slotEnd = windowEnd
		}
		b = append(b, mergedSlotChar(spans, cur, slotEnd))
	}
	return string(b)
}

type availSpan struct {
	start time.Time
	end   time.Time
	rank  int
}

func parseEventSpans(events []CalendarEvent) []availSpan {
	out := make([]availSpan, 0, len(events))
	for i := range events {
		s, errS := time.Parse(time.RFC3339, events[i].StartTime)
		e, errE := time.Parse(time.RFC3339, events[i].EndTime)
		if errS != nil || errE != nil {
			continue
		}
		out = append(out, availSpan{start: s, end: e, rank: mergedStatusRank(events[i].Status, events[i].BusyType)})
	}
	return out
}

func mergedStatusRank(status int32, busyType string) int {
	switch status {
	case mapi.BusyOOF:
		return 3
	case mapi.BusyBusy:
		return 2
	case mapi.BusyTentative:
		return 1
	}
	switch busyType {
	case "OOF":
		return 3
	case "Busy":
		return 2
	case "Tentative":
		return 1
	default:
		return 0
	}
}

func mergedSlotChar(spans []availSpan, cur, slotEnd time.Time) byte {
	best := 0
	for i := range spans {
		if spans[i].start.Before(slotEnd) && spans[i].end.After(cur) && spans[i].rank > best {
			best = spans[i].rank
		}
	}
	return byte('0' + best)
}

func buildEWSWorkingHoursFromStore(accounts directory.Accounts, email string, st *objectstore.Store, ref time.Time) *ewsWorkingHours {
	wh, found, err := st.GetWorkHours()
	if err != nil || !found {
		wh = oxcfg.DefaultWorkHours()
	}
	loc := resolveWorkingLocation(accounts, email, wh.TimeZone.Name)
	if !wh.TimeZone.HasBias {
		wh.TimeZone = oxcfg.BuildWorkHoursTimeZone(loc, loc.String(), ref.Year())
	}
	return formatEWSWorkingHours(wh)
}

func buildEWSWorkingHoursFromBridge(accounts directory.Accounts, email string, fb *podbridge.FreeBusyWorkHours, ref time.Time) *ewsWorkingHours {
	wh := oxcfg.DefaultWorkHours()
	tzName := ""
	if fb != nil {
		wh.StartMinute = fb.StartMinute
		wh.EndMinute = fb.EndMinute
		tzName = fb.Timezone
		wh.WorkDays = make([]time.Weekday, 0, len(fb.WorkDays))
		for i := range fb.WorkDays {
			wh.WorkDays = append(wh.WorkDays, time.Weekday(fb.WorkDays[i]))
		}
	}
	loc := resolveWorkingLocation(accounts, email, tzName)
	wh.TimeZone = oxcfg.BuildWorkHoursTimeZone(loc, loc.String(), ref.Year())
	return formatEWSWorkingHours(wh)
}

func resolveWorkingLocation(accounts directory.Accounts, email, rawName string) *time.Location {
	if rawName != "" {
		if loc := oxcical.ZoneByID(rawName); loc != nil {
			return loc
		}
	}
	if accounts != nil {
		if loc := directory.UserZone(accounts, email); loc != nil {
			return loc
		}
	}
	return time.UTC
}

func formatEWSWorkingHours(wh oxcfg.WorkHours) *ewsWorkingHours {
	days := oxcfg.FormatWorkDays(wh.WorkDays)
	if days == "" {
		days = "Monday Tuesday Wednesday Thursday Friday"
	}
	return &ewsWorkingHours{
		TimeZone: ewsSerializableTZ{
			Bias:         wh.TimeZone.BiasMinutes,
			StandardTime: toEWSTZTime(wh.TimeZone.Standard),
			DaylightTime: toEWSTZTime(wh.TimeZone.Daylight),
		},
		WorkingPeriodArray: []ewsWorkingPeriod{{
			DayOfWeek:          days,
			StartTimeInMinutes: wh.StartMinute,
			EndTimeInMinutes:   wh.EndMinute,
		}},
	}
}

func toEWSTZTime(tr *oxcfg.DSTTransition) ewsSerializableTZTime {
	if tr == nil {
		return ewsSerializableTZTime{Time: "00:00:00", DayOfWeek: "Sunday"}
	}
	month, order := parseRelativeDSTDate(tr.ChangeDate.Date)
	return ewsSerializableTZTime{
		Bias:      tr.Bias,
		Time:      nonEmptyEWS(tr.ChangeDate.Time, "02:00:00"),
		DayOrder:  order,
		Month:     month,
		DayOfWeek: weekdayNameForIndex(tr.ChangeDate.DayOfWeek),
	}
}

func parseRelativeDSTDate(raw string) (month, order int) {
	parts := strings.Split(strings.TrimSpace(raw), "/")
	if len(parts) != 3 {
		return 0, 0
	}
	m, errM := strconv.Atoi(parts[1])
	o, errO := strconv.Atoi(parts[2])
	if errM != nil || errO != nil {
		return 0, 0
	}
	return m, o
}

func weekdayNameForIndex(idx int) string {
	names := []string{"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"}
	if idx >= 0 && idx < len(names) {
		return names[idx]
	}
	return "Sunday"
}

func nonEmptyEWS(s, fallback string) string {
	if strings.TrimSpace(s) != "" {
		return strings.TrimSpace(s)
	}
	return fallback
}
