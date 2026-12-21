package dav

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"hermex/internal/directory"
	"hermex/internal/ews"
	"hermex/internal/federation"
	"hermex/internal/itip"
	"hermex/internal/mapi"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
	"hermex/internal/oxcical"
	"hermex/internal/podbridge"
	"hermex/internal/serve"
)

// CalDAV scheduling (RFC 6638). The scheduling Outbox accepts a POST carrying an
// iTIP message; this increment serves the free-busy request (METHOD:REQUEST with a
// VFREEBUSY): for each ATTENDEE that resolves to a local mailbox the server computes
// that user's busy periods and returns them in a CALDAV:schedule-response. hermEX
// does not perform server-to-server (iSchedule) lookups, so a non-local attendee is
// reported as an invalid calendar user rather than queried remotely.

// handleOutboxPost answers a POST to the scheduling Outbox (RFC 6638 §5): a
// VFREEBUSY request is answered with each attendee's busy periods, while an event
// component (VEVENT) carrying an iTIP METHOD is delivered to its recipients.
func (s *Server) handleOutboxPost(w http.ResponseWriter, r *http.Request, user string) {
	body, err := serve.ReadBody(r.Body, s.icalLimit())
	if err != nil {
		s.davError(w, err, http.StatusBadRequest)
		return
	}
	root := parseICalNode(string(body))
	if root == nil || !strings.EqualFold(root.name, "VCALENDAR") {
		s.schedulePreconditionFail(w, "valid-scheduling-message", http.StatusBadRequest)
		return
	}
	for _, c := range root.kids {
		switch strings.ToUpper(c.name) {
		case "VFREEBUSY":
			s.outboxFreeBusy(w, user, c)
			return
		case "VEVENT", "VTODO":
			s.outboxDeliver(w, user, root, c, string(body))
			return
		}
	}
	http.Error(w, "unsupported scheduling message", http.StatusNotImplemented)
}

// outboxFreeBusy answers a free-busy request: for each ATTENDEE that resolves to a
// local mailbox it returns that user's busy periods (RFC 6638 §5).
func (s *Server) outboxFreeBusy(w http.ResponseWriter, user string, vfb *icalNode) {
	// valid-organizer (RFC 6638 §5.2.6): the ORGANIZER must be a calendar user
	// address of the Outbox owner.
	if !addrMatchesOwner(user, firstPropValue(vfb, "ORGANIZER")) {
		s.schedulePreconditionFail(w, "valid-organizer", http.StatusForbidden)
		return
	}

	// The query window is the request VFREEBUSY's DTSTART/DTEND, both required
	// (RFC 5546 3.3.2), with the end after the start and no wider than the
	// free/busy window every other surface serves (ews.MaxAvailabilityWindow).
	rangeStart, okS := propTimeValue(vfb, "DTSTART")
	rangeEnd, okE := propTimeValue(vfb, "DTEND")
	if !okS || !okE || !rangeEnd.After(rangeStart) || rangeEnd.Sub(rangeStart) > ews.MaxAvailabilityWindow {
		s.schedulePreconditionFail(w, "valid-scheduling-message", http.StatusBadRequest)
		return
	}

	// Each attendee opens a store and scans a whole calendar, so bound how many one
	// scheduling request may ask for.
	attendees := vfb.propsByName("ATTENDEE")
	if max := maxFreeBusyTargets(); len(attendees) > max {
		attendees = attendees[:max]
	}
	resp := &scheduleResponse{}
	for _, att := range attendees {
		recipient := strings.TrimSpace(att.value)
		resp.Responses = append(resp.Responses, s.attendeeResponse(user, recipient, rangeStart, rangeEnd, okS, okE))
	}
	s.writeScheduleResponse(w, resp)
}

// attendeeResponse answers one attendee of a free/busy query: its busy time, an
// RFC 6638 3.8 when its calendar grants the organizer no free/busy right, or an
// invalid-recipient status.
func (s *Server) attendeeResponse(user, recipient string, rangeStart, rangeEnd time.Time, okS, okE bool) scheduleRespItem {
	addr := stripMailto(recipient)
	path, ok := s.accounts.Resolve(addr)
	if !ok {
		return s.federatedAttendeeResponse(user, recipient, addr, rangeStart, rangeEnd, okS, okE, invalidRecipient(recipient))
	}
	if reach, err := directory.MayReach(s.accounts, user, addr); err != nil || !reach {
		denied := scheduleRespItem{Recipient: href{Href: recipient}, RequestStatus: "3.8;No authority"}
		if err != nil {
			return denied
		}
		return s.federatedAttendeeResponse(user, recipient, addr, rangeStart, rangeEnd, okS, okE, denied)
	}
	var (
		data string
		err  error
	)
	if nodeID, remote := s.remoteUserNode(addr); remote {
		data, err = s.remoteAttendeeFreeBusy(nodeID, user, recipient, rangeStart, rangeEnd, okS, okE)
	} else {
		data, err = s.attendeeFreeBusy(path, user, recipient, rangeStart, rangeEnd, okS, okE)
	}
	switch {
	case errors.Is(err, errNoFreeBusyRight):
		return scheduleRespItem{Recipient: href{Href: recipient}, RequestStatus: "3.8;No authority"}
	case err != nil:
		return invalidRecipient(recipient)
	}
	return scheduleRespItem{Recipient: href{Href: recipient}, RequestStatus: "2.0;Success", CalendarData: data}
}

func (s *Server) federatedAttendeeResponse(user, recipient, addr string, rangeStart, rangeEnd time.Time, okS, okE bool, fallback scheduleRespItem) scheduleRespItem {
	if s.Federation == nil {
		return fallback
	}
	res := s.Federation.QueryOutbound(context.Background(), federation.QueryRequest{
		Caller:   user,
		Target:   addr,
		Start:    rangeStart,
		End:      rangeEnd,
		Protocol: "caldav",
	})
	if !res.Allowed {
		return fallback
	}
	lines := federatedFBLines(res.Events, freeBusyWindow{start: rangeStart, end: rangeEnd, okS: okS, okE: okE})
	data := renderVFreeBusyLines(user, recipient, rangeStart, rangeEnd, okS, okE, lines)
	return scheduleRespItem{Recipient: href{Href: recipient}, RequestStatus: "2.0;Success", CalendarData: data}
}

func federatedFBLines(events []federation.Event, win freeBusyWindow) []fbLine {
	var out []fbLine
	for _, ev := range events {
		fbType := fedFBType(ev.Status)
		if fbType == "" {
			continue
		}
		st, err1 := time.Parse(time.RFC3339, ev.StartTime)
		en, err2 := time.Parse(time.RFC3339, ev.EndTime)
		if err1 != nil || err2 != nil || !en.After(st) || !win.overlaps(st, en) {
			continue
		}
		cs, ce := win.clamp(st, en)
		out = append(out, fbLine{fbType: fbType, span: formatICalUTCZ(cs) + "/" + formatICalUTCZ(ce)})
	}
	return out
}

func fedFBType(status int32) string {
	switch status {
	case mapi.BusyTentative:
		return "BUSY-TENTATIVE"
	case mapi.BusyOOF:
		return "BUSY-UNAVAILABLE"
	case mapi.BusyBusy:
		return "BUSY"
	default:
		return ""
	}
}

// outboxDeliver delivers an iTIP scheduling message (REQUEST/CANCEL from the
// organizer, REPLY from an attendee) to its recipients through the shared mail
// submission path, then reports per-recipient status (RFC 6638 §5.2). The message
// is wrapped as iMIP via oxcmail.Export, the one proven outgoing-mail path, and
// handed to mta.DeliverAndRelay, which files it in each local recipient's mailbox
// and relays external ones when a spool is configured.
func (s *Server) outboxDeliver(w http.ResponseWriter, user string, root, comp *icalNode, body string) {
	method := strings.ToUpper(firstPropValue(root, "METHOD"))
	recipients, ok := s.itipRecipients(w, user, method, comp)
	if !ok {
		return
	}

	raw, err := buildITIP(user, recipients, scheduleSubject(method, firstPropValue(comp, "SUMMARY")), body, method)
	if err != nil {
		s.davError(w, err, http.StatusInternalServerError)
		return
	}
	unresolved, err := mta.DeliverAndRelay(s.accounts, s.spool, user, stripMailtoAll(recipients), raw, time.Now())
	if err != nil {
		s.davError(w, err, http.StatusInternalServerError)
		return
	}
	s.writeScheduleResponse(w, deliveryResponse(recipients, unresolved))
}

// itipRecipients resolves who an outbox POST is addressed to and enforces the
// originator preconditions. An attendee-originated method (a reply) is addressed
// to the organizer; an organizer-originated one (a request/cancel) to the
// attendees. On a refusal the response is already written.
func (s *Server) itipRecipients(w http.ResponseWriter, user, method string, comp *icalNode) ([]string, bool) {
	organizer := firstPropValue(comp, "ORGANIZER")
	attendees := allPropValues(comp, "ATTENDEE")

	var recipients []string
	switch method {
	case "REPLY", "REFRESH", "COUNTER":
		// The Outbox owner must be one of the attendees on whose behalf the reply is
		// sent, and the organizer is the sole recipient.
		if !ownerAmong(user, attendees) || organizer == "" {
			s.schedulePreconditionFail(w, "valid-organizer", http.StatusForbidden)
			return nil, false
		}
		recipients = []string{organizer}
	default:
		// valid-organizer (RFC 6638 §5.2.6): the ORGANIZER must be the Outbox owner.
		if !addrMatchesOwner(user, organizer) {
			s.schedulePreconditionFail(w, "valid-organizer", http.StatusForbidden)
			return nil, false
		}
		recipients = attendees
	}
	if len(recipients) == 0 || method == "" {
		s.schedulePreconditionFail(w, "valid-scheduling-message", http.StatusBadRequest)
		return nil, false
	}
	return recipients, true
}

// deliveryResponse reports per-recipient status (RFC 6638 5.2): a recipient the
// submission path could not resolve is reported invalid, every other one succeeds.
func deliveryResponse(recipients, unresolved []string) *scheduleResponse {
	bad := make(map[string]bool, len(unresolved))
	for _, u := range unresolved {
		bad[strings.ToLower(u)] = true
	}
	resp := &scheduleResponse{}
	for _, rcpt := range recipients {
		if bad[strings.ToLower(stripMailto(rcpt))] {
			resp.Responses = append(resp.Responses, invalidRecipient(rcpt))
			continue
		}
		resp.Responses = append(resp.Responses, scheduleRespItem{
			Recipient:     href{Href: rcpt},
			RequestStatus: "2.0;Success",
		})
	}
	return resp
}

// buildITIP wraps an iTIP scheduling message as an iMIP email (RFC 6047) addressed
// from the originator to the recipients, carrying the iCalendar as a text/calendar
// part with its METHOD.
func buildITIP(originator string, recipients []string, subject, body, method string) ([]byte, error) {
	return itip.Message(itip.Mail{From: originator, To: recipients, Subject: subject, Calendar: []byte(body), Method: method})
}

// allPropValues returns the values of every property of the given name in a
// component (e.g. the full ATTENDEE list).
func allPropValues(n *icalNode, name string) []string {
	var out []string
	for _, p := range n.propsByName(name) {
		out = append(out, strings.TrimSpace(p.value))
	}
	return out
}

// ownerAmong reports whether the Outbox owner is one of the listed calendar
// addresses.
func ownerAmong(user string, addrs []string) bool {
	for _, a := range addrs {
		if addrMatchesOwner(user, a) {
			return true
		}
	}
	return false
}

// stripMailtoAll strips the mailto: scheme from each address for directory
// resolution and relay routing.
func stripMailtoAll(addrs []string) []string {
	out := make([]string, len(addrs))
	for i, a := range addrs {
		out[i] = stripMailto(a)
	}
	return out
}

// scheduleSubject builds a human-readable iMIP subject from the iTIP method and the
// event summary.
func scheduleSubject(method, summary string) string {
	if summary == "" {
		summary = "Meeting"
	}
	switch method {
	case "CANCEL":
		return "Canceled: " + summary
	case "REPLY":
		return "Response: " + summary
	default:
		return summary
	}
}

// invalidRecipient marks a recipient that does not resolve to a local mailbox; a
// remote address would require an iSchedule lookup hermEX does not perform.
func invalidRecipient(recipient string) scheduleRespItem {
	return scheduleRespItem{
		Recipient:     href{Href: recipient},
		RequestStatus: "3.7;Invalid calendar user",
	}
}

// errNoFreeBusyRight marks an attendee whose calendar grants the requester no
// free/busy right.
var errNoFreeBusyRight = errors.New("dav: no free/busy right on the attendee's calendar")

// freeBusyRights is the rights mask that admits a free/busy read, the one EWS
// and webmail apply.
const freeBusyRights = mapi.FrightsFreeBusySimple | mapi.FrightsFreeBusyDetailed | mapi.FrightsReadAny

// attendeeFreeBusy computes one local attendee's busy periods over the requested
// window and renders them as an iTIP free-busy reply (RFC 5546 §3.3.2). Another
// user's calendar answers only when it grants the organizer a free/busy right,
// so an attendee who withdrew it is not readable through CalDAV either.
func (s *Server) attendeeFreeBusy(mailboxPath, organizer, recipient string, rangeStart, rangeEnd time.Time, okS, okE bool) (string, error) {
	st, err := objectstore.OpenExisting(mailboxPath)
	if err != nil {
		return "", err
	}
	defer s.closeStore(st)
	if !strings.EqualFold(stripMailto(recipient), organizer) {
		perm, err := st.ResolvePermission(int64(mapi.PrivateFIDCalendar), organizer)
		if err != nil {
			return "", err
		}
		if perm&freeBusyRights == 0 {
			return "", errNoFreeBusyRight
		}
	}
	periods, err := busyPeriods(st, int64(mapi.PrivateFIDCalendar), rangeStart, rangeEnd, okS, okE)
	if err != nil {
		return "", err
	}
	win := freeBusyWindow{start: rangeStart, end: rangeEnd, okS: okS, okE: okE}
	fb := availabilityFBPeriods(st, win)
	for _, p := range periods {
		fb = append(fb, fbLine{fbType: "BUSY", span: p})
	}
	return renderVFreeBusyLines(organizer, recipient, rangeStart, rangeEnd, okS, okE, fb), nil
}

func (s *Server) remoteAttendeeFreeBusy(nodeID int, organizer, recipient string, rangeStart, rangeEnd time.Time, okS, okE bool) (string, error) {
	win := freeBusyWindow{start: rangeStart, end: rangeEnd, okS: okS, okE: okE}
	lo, hi := win.expansionBounds()
	addr := stripMailto(recipient)
	resp, err := s.Bridge.QueryFreeBusy(context.Background(), nodeID, podbridge.FreeBusyReq{
		Caller:    organizer,
		Target:    addr,
		Start:     lo,
		End:       hi,
		SkipPerms: strings.EqualFold(addr, organizer),
	})
	if err != nil {
		return "", err
	}
	if !resp.Allowed {
		if resp.Error == "denied" {
			return "", errNoFreeBusyRight
		}
		return "", errors.New(resp.Error)
	}
	periods := remoteBusyPeriods(resp.Events, win)
	return renderVFreeBusy(organizer, recipient, rangeStart, rangeEnd, okS, okE, periods), nil
}

func remoteBusyPeriods(events []podbridge.FreeBusyEvent, win freeBusyWindow) []string {
	var periods []string
	for _, ev := range events {
		if !mapi.BusyStatusOccupies(ev.Status) {
			continue
		}
		st, err1 := time.Parse(time.RFC3339, ev.StartTime)
		en, err2 := time.Parse(time.RFC3339, ev.EndTime)
		if err1 != nil || err2 != nil || !en.After(st) || !win.overlaps(st, en) {
			continue
		}
		cs, ce := win.clamp(st, en)
		periods = append(periods, formatICalUTCZ(cs)+"/"+formatICalUTCZ(ce))
	}
	return periods
}

func renderVFreeBusy(organizer, recipient string, rangeStart, rangeEnd time.Time, okS, okE bool, periods []string) string {
	lines := make([]fbLine, 0, len(periods))
	for _, p := range periods {
		lines = append(lines, fbLine{fbType: "BUSY", span: p})
	}
	return renderVFreeBusyLines(organizer, recipient, rangeStart, rangeEnd, okS, okE, lines)
}

type fbLine struct {
	fbType string
	span   string
}

func renderVFreeBusyLines(organizer, recipient string, rangeStart, rangeEnd time.Time, okS, okE bool, lines []fbLine) string {
	b := []byte("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//hermEX//CalDAV//EN\r\nMETHOD:REPLY\r\nBEGIN:VFREEBUSY\r\n")
	if okS {
		b = fmt.Appendf(b, "DTSTART:%s\r\n", formatICalUTCZ(rangeStart))
	}
	if okE {
		b = fmt.Appendf(b, "DTEND:%s\r\n", formatICalUTCZ(rangeEnd))
	}
	b = fmt.Appendf(b, "ORGANIZER:mailto:%s\r\n", organizer)
	b = fmt.Appendf(b, "ATTENDEE:%s\r\n", recipient)
	b = fmt.Appendf(b, "DTSTAMP:%s\r\n", formatICalUTCZ(time.Now()))
	for _, l := range lines {
		b = fmt.Appendf(b, "FREEBUSY;FBTYPE=%s:%s\r\n", l.fbType, l.span)
	}
	b = append(b, "END:VFREEBUSY\r\nEND:VCALENDAR\r\n"...)
	return string(b)
}

func effectiveCalendarAvailability(st *objectstore.Store) string {
	if st == nil {
		return ""
	}
	if raw, ok, err := st.GetCalendarAvailability(); err == nil && ok {
		return raw
	}
	if wh, found, err := st.GetWorkHours(); err == nil && found {
		return oxcical.WorkHoursToVAvailability(wh)
	}
	return ""
}

func availabilityFBPeriods(st *objectstore.Store, win freeBusyWindow) []fbLine {
	avail := effectiveCalendarAvailability(st)
	if avail == "" {
		return nil
	}
	lo, hi := boundedAvailWindow(win)
	spans, err := oxcical.ExpandAvailability(avail, lo, hi, nil)
	if err != nil {
		return nil
	}
	out := make([]fbLine, 0, len(spans))
	for _, sp := range spans {
		if !win.overlaps(sp.Start, sp.End) {
			continue
		}
		cs, ce := win.clamp(sp.Start, sp.End)
		out = append(out, fbLine{fbType: sp.FBType, span: formatICalUTCZ(cs) + "/" + formatICalUTCZ(ce)})
	}
	return out
}

func boundedAvailWindow(win freeBusyWindow) (time.Time, time.Time) {
	const fallbackSpan = 90 * 24 * time.Hour
	switch {
	case win.okS && win.okE:
		return win.start, win.end
	case win.okS:
		return win.start, win.start.Add(fallbackSpan)
	case win.okE:
		return win.end.Add(-fallbackSpan), win.end
	default:
		now := time.Now().UTC()
		return now, now.Add(fallbackSpan)
	}
}

// busyPeriods aggregates the BUSY (non-transparent) VEVENT spans in a calendar
// folder that overlap [rangeStart,rangeEnd), each clamped to the range, as
// iCalendar PERIOD strings for a VFREEBUSY (RFC 4791 §7.10). okS/okE mark which
// bounds are set; an unset bound leaves that side open.
func busyPeriods(st *objectstore.Store, fid int64, rangeStart, rangeEnd time.Time, okS, okE bool) ([]string, error) {
	objs, err := folderObjectsForRange(st, fid, rangeStart, rangeEnd, okS, okE)
	if err != nil {
		return nil, err
	}
	win := freeBusyWindow{start: rangeStart, end: rangeEnd, okS: okS, okE: okE}
	var periods []string
	for _, o := range objs {
		data, err := calendarData(st, o.ID)
		if err != nil {
			continue
		}
		periods = append(periods, objectBusyPeriods(data, win)...)
	}
	return periods, nil
}

// freeBusyWindow is the range a free-busy query asked about. okS/okE mark which
// bounds are set; an unset bound leaves that side open.
type freeBusyWindow struct {
	start, end time.Time
	okS, okE   bool
}

// overlaps reports whether an event span falls inside the window.
func (w freeBusyWindow) overlaps(start, end time.Time) bool {
	if w.okE && !start.Before(w.end) {
		return false
	}
	if w.okS && !end.After(w.start) {
		return false
	}
	return true
}

// clamp trims an event span to the window's set bounds.
func (w freeBusyWindow) clamp(start, end time.Time) (time.Time, time.Time) {
	if w.okS && start.Before(w.start) {
		start = w.start
	}
	if w.okE && end.After(w.end) {
		end = w.end
	}
	return start, end
}

// objectBusyPeriods returns the busy PERIOD strings one stored object contributes.
func objectBusyPeriods(data string, win freeBusyWindow) []string {
	root := parseICalNode(data)
	if root == nil {
		return nil
	}
	if periods, ok := seriesBusyPeriods(root, data, win); ok {
		return periods
	}
	var periods []string
	for _, ev := range root.kids {
		if !strings.EqualFold(ev.name, "VEVENT") {
			continue
		}
		if p, ok := eventBusyPeriod(ev, win); ok {
			periods = append(periods, p)
		}
	}
	return periods
}

// openRangeEnd stands in for an absent time-range end ("+infinity", RFC 4791
// 9.9) when a series is expanded; the expansion's own period limit bounds the
// work an open-ended rule can cost.
var openRangeEnd = time.Date(9999, 12, 31, 0, 0, 0, 0, time.UTC)

// seriesBusyPeriods renders every instance of a recurring object inside the
// window, because RFC 4791 9.9 says a time-range test "MUST consider every
// recurrence instance". ok is false for an object that is not a series, which
// the caller renders as single events.
func seriesBusyPeriods(root *icalNode, data string, win freeBusyWindow) ([]string, bool) {
	master := seriesMaster(root)
	if master == nil {
		return nil, false
	}
	if isTransparent(master) {
		return nil, true
	}
	lo, hi := win.expansionBounds()
	insts, ok := oxcical.InstancesIn([]byte(data), lo, hi)
	if !ok {
		return nil, false
	}
	periods := make([]string, 0, len(insts))
	for _, in := range insts {
		cs, ce := win.clamp(in.Start, in.End)
		periods = append(periods, formatICalUTCZ(cs)+"/"+formatICalUTCZ(ce))
	}
	return periods, true
}

// seriesMaster returns the VEVENT that defines a series (the one without a
// RECURRENCE-ID, carrying an RRULE or RDATE), or nil when the object is not one.
func seriesMaster(root *icalNode) *icalNode {
	for _, ev := range root.kids {
		if !strings.EqualFold(ev.name, "VEVENT") || len(ev.propsByName("RECURRENCE-ID")) > 0 {
			continue
		}
		if len(ev.propsByName("RRULE"))+len(ev.propsByName("RDATE")) > 0 {
			return ev
		}
		return nil
	}
	return nil
}

// expansionBounds is the window a series is expanded over, an absent bound read
// as -infinity or +infinity (RFC 4791 9.9).
func (w freeBusyWindow) expansionBounds() (time.Time, time.Time) {
	lo, hi := time.Time{}, openRangeEnd
	if w.okS {
		lo = w.start
	}
	if w.okE {
		hi = w.end
	}
	return lo, hi
}

// eventBusyPeriod renders one VEVENT as the PERIOD it blocks, clamped to the
// window. It reports false for an event that blocks no time in the window.
func eventBusyPeriod(ev *icalNode, win freeBusyWindow) (string, bool) {
	if isTransparent(ev) {
		return "", false
	}
	start, end, ok := eventSpan(ev)
	if !ok {
		return "", false
	}
	if !win.overlaps(start, end) {
		return "", false
	}
	cs, ce := win.clamp(start, end)
	return formatICalUTCZ(cs) + "/" + formatICalUTCZ(ce), true
}

// isTransparent reports whether an event is marked TRANSP:TRANSPARENT, which does
// not block time (RFC 4791 §7.10).
func isTransparent(ev *icalNode) bool {
	tp := ev.propsByName("TRANSP")
	return len(tp) > 0 && strings.EqualFold(strings.TrimSpace(tp[0].value), "TRANSPARENT")
}

// firstPropValue returns the value of a component's first property of the given
// name, or "" when absent.
func firstPropValue(n *icalNode, name string) string {
	if ps := n.propsByName(name); len(ps) > 0 {
		return strings.TrimSpace(ps[0].value)
	}
	return ""
}

// propTimeValue parses a component's first property of the given name as a UTC
// instant.
func propTimeValue(n *icalNode, name string) (time.Time, bool) {
	ps := n.propsByName(name)
	if len(ps) == 0 {
		return time.Time{}, false
	}
	pt, ok := propTime(ps[0])
	return pt.at, ok
}

// addrMatchesOwner reports whether a calendar user address identifies the Outbox
// owner: their mailto: address or principal URL.
func addrMatchesOwner(user, val string) bool {
	val = strings.TrimSpace(val)
	return strings.EqualFold(val, "mailto:"+user) || val == principalPath(user)
}

// stripMailto removes a leading "mailto:" scheme (any case) from a calendar user
// address, leaving the bare email for directory resolution.
func stripMailto(uri string) string {
	uri = strings.TrimSpace(uri)
	if len(uri) >= 7 && strings.EqualFold(uri[:7], "mailto:") {
		return uri[7:]
	}
	return uri
}

// schedulePreconditionFail writes a DAV:error carrying the named CalDAV
// precondition at the given status (RFC 6638 §5.2).
func (s *Server) schedulePreconditionFail(w http.ResponseWriter, precondition string, status int) {
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.WriteHeader(status)
	s.writeBody(w, fmt.Appendf(nil, "%s<D:error xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><C:%s/></D:error>\n", xml.Header, precondition))
}

// writeScheduleResponse serializes a CALDAV:schedule-response (RFC 6638 §5.2).
func (s *Server) writeScheduleResponse(w http.ResponseWriter, resp *scheduleResponse) {
	body, err := xml.Marshal(resp)
	if err != nil {
		// resp is a server-built struct, so a marshal failure is an internal bug,
		// not client data; return a generic message rather than the raw error.
		http.Error(w, "an internal error occurred", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	s.writeBody(w, append([]byte(xml.Header), body...))
}

// defaultFreeBusyTargets caps how many mailboxes one availability request may fan
// out to when no operator limit is set. Each target costs a store open and a full
// calendar scan, and the request admits far more list entries than that, so the
// count needs its own bound; the byte cap does not provide one.
const defaultFreeBusyTargets = 100

// freeBusyTargetLimit holds the operator-set availability target cap (0 = use the
// default), set by SetMaxFreeBusyTargets and read live per request.
var freeBusyTargetLimit atomic.Int64

// SetMaxFreeBusyTargets sets how many mailboxes one availability request may fan out
// to (0 restores the built-in default). It is safe to call concurrently with request
// handling, so an operator's edit applies without a restart.
func SetMaxFreeBusyTargets(n int64) {
	if n < 0 {
		n = 0
	}
	freeBusyTargetLimit.Store(n)
}

// maxFreeBusyTargets returns the cap in force.
func maxFreeBusyTargets() int {
	if n := freeBusyTargetLimit.Load(); n > 0 {
		return int(n)
	}
	return defaultFreeBusyTargets
}

// folderObjectsForRange lists a calendar folder's objects, letting the store apply
// the range when both bounds are set. The store's window is wider than the exact
// span test each caller runs afterwards, so this only skips objects that test would
// skip too. It matters because the exact test needs the object's iCalendar, and
// exporting one per object costs the whole calendar on every free-busy request.
func folderObjectsForRange(st *objectstore.Store, fid int64, rangeStart, rangeEnd time.Time, okS, okE bool) ([]objectstore.FolderObject, error) {
	if !okS || !okE {
		return st.ListFolderObjects(fid) // an open-ended range bounds nothing
	}
	startTag, endTag, ok := st.AppointmentTimeTags()
	if !ok {
		return st.ListFolderObjects(fid)
	}
	objs, err := st.ListFolderObjectsInWindow(fid, startTag, endTag, rangeStart, rangeEnd)
	if err != nil {
		return nil, err
	}
	// A series master carries only its first instance's times, so a series that
	// began before the window is added whole and expanded by the caller.
	ids, err := st.GetNamedPropIDs(false, []mapi.PropertyName{mapi.NameRecurring})
	if err != nil || len(ids) != 1 || ids[0] == 0 {
		return objs, err
	}
	series, err := st.ListFolderObjectsWithFlag(fid, mapi.MakeTag(ids[0], mapi.PtBoolean))
	if err != nil {
		return nil, err
	}
	return mergeObjects(objs, series), nil
}

// mergeObjects appends the objects of b that a does not already hold.
func mergeObjects(a, b []objectstore.FolderObject) []objectstore.FolderObject {
	seen := make(map[int64]bool, len(a))
	for _, o := range a {
		seen[o.ID] = true
	}
	for _, o := range b {
		if !seen[o.ID] {
			seen[o.ID] = true
			a = append(a, o)
		}
	}
	return a
}
