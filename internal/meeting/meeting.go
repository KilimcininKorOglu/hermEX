// Package meeting carries the protocol-neutral meeting-response workflow shared by
// EWS (MS-OXWSMTGS) and ActiveSync (MS-ASCMD MeetingResponse): recording an
// attendee's accept/tentative/decline on a meeting request, stamping the request,
// filing the appointment in the Calendar, and notifying the organizer with an iTIP
// REPLY. The orchestration lives here so each protocol handler only decodes its own
// request and renders its own response.
package meeting

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
	"hermex/internal/oxcical"
	"hermex/internal/oxcmail"
	"hermex/internal/relay"
	"hermex/internal/subaddress"
)

// Response is an attendee's standing on a meeting (PidLidResponseStatus, MS-OXOCAL
// 2.2.1.11).
const (
	ResponseTentative int32 = 2
	ResponseAccepted  int32 = 3
	ResponseDeclined  int32 = 4
)

// PidLidAppointmentStateFlags bits (MS-OXOCAL 2.2.1.10): the item is a meeting and
// was received as an invitation rather than organized here.
const (
	asfMeeting  int32 = 0x1
	asfReceived int32 = 0x2
)

// PidLidBusyStatus values (MS-OXOCAL 2.2.1.2): the response sets how the
// appointment shows on the attendee's free/busy.
const (
	busyFree      = mapi.BusyFree
	busyTentative = mapi.BusyTentative
	busyBusy      = mapi.BusyBusy
)

// ErrRequestNotFound is returned when the referenced meeting request cannot be
// opened, so a protocol handler can map it to its own not-found status.
var ErrRequestNotFound = errors.New("meeting: request not found")

// openMeetingMessage opens the message a caller names. A message that does not
// exist is ErrRequestNotFound, which surfaces answer as a client error; any other
// failure is the store's and is returned as it is, so it is not reported as a
// missing message.
func openMeetingMessage(st *objectstore.Store, messageID int64) (*oxcmail.Message, error) {
	msg, err := st.OpenMessage(messageID)
	if errors.Is(err, objectstore.ErrNotFound) {
		return nil, ErrRequestNotFound
	}
	return msg, err
}

// Errors for a message an attendee cannot answer. A meeting response, a counter
// proposal and a cancellation carry a calendar part like a request does, and
// answering one would overwrite the meeting it names with the message's own
// properties; a meeting the mailbox organizes or one its organizer canceled has no
// invitation left to answer.
var (
	ErrNotARequest = errors.New("meeting: not a meeting request")
	ErrOrganizer   = errors.New("meeting: the mailbox organizes this meeting")
	ErrCanceled    = errors.New("meeting: the meeting was canceled")
	// ErrForeignOrganizer wraps ErrNotARequest: a request that shares the UID of a
	// meeting the calendar holds but names another organizer is no update of that
	// meeting, so it is not a request this mailbox answers for it.
	ErrForeignOrganizer = fmt.Errorf("%w: the request is not from the meeting's organizer", ErrNotARequest)
)

// openAnswerable opens the message a response answers and checks that an attendee
// can answer it: a meeting request the mailbox received, or the calendar item of a
// meeting the mailbox was invited to that is still on.
func openAnswerable(st *objectstore.Store, messageID int64, tags Tags) (*oxcmail.Message, error) {
	req, err := openMeetingMessage(st, messageID)
	if err != nil {
		return nil, err
	}
	class := strings.ToLower(propStr(req.Props, mapi.PrMessageClass))
	switch {
	case isClass(class, requestClass):
		return req, requestAnswerable(st, req, tags)
	case isClass(class, "IPM.Appointment"):
		return req, appointmentAnswerable(longVal(req.Props, tags.State))
	}
	return nil, ErrNotARequest
}

// requestAnswerable checks that a meeting request is one the mailbox received. The
// organizer keeps a copy of the invitation it sent, and that copy is a request like
// the one each attendee got; answering it would file the organizer's own meeting as
// one received from someone else. A meeting the calendar holds without the received
// flag is the mailbox's own ([MS-OXOCAL] 2.2.1.10). A request naming another
// organizer than the stored meeting is refused too: the UID alone would let anyone
// who knows it move, rewrite or, by a decline, remove a meeting in this calendar.
func requestAnswerable(st *objectstore.Store, req *oxcmail.Message, tags Tags) error {
	appt, ok := findCalendarByUID(st, tags.UID, uidOf(req.Props, tags))
	if !ok {
		return nil
	}
	props, err := st.GetMessageProperties(appt, tags.State, mapi.PrSentRepresentingSmtpAddress)
	if err != nil {
		return err
	}
	if longVal(props, tags.State)&asfReceived == 0 {
		return ErrOrganizer
	}
	if !sameAddress(propStr(props, mapi.PrSentRepresentingSmtpAddress), propStr(req.Props, mapi.PrSentRepresentingSmtpAddress)) {
		return ErrForeignOrganizer
	}
	return nil
}

// sameAddress reports whether two addresses name the same mailbox. An empty one
// matches nothing, so a meeting with no recorded organizer takes no update.
func sameAddress(a, b string) bool {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	if a == "" || b == "" {
		return false
	}
	if strings.EqualFold(a, b) {
		return true
	}
	subA := subaddress.Parse(a)
	subB := subaddress.Parse(b)
	baseA := a
	if subA.OK {
		baseA = subA.Base
	}
	baseB := b
	if subB.OK {
		baseB = subB.Base
	}
	return strings.EqualFold(baseA, baseB)
}

// UpdateFromOrganizer reports whether a delivered request may update the meeting
// the calendar holds under its UID: true when the calendar holds none, or holds it
// as a received meeting whose organizer is the envelope sender. It is the
// delivery-time counterpart of the cancellation check, which compares the same
// two addresses.
func UpdateFromOrganizer(st *objectstore.Store, sender string, messageID int64) (bool, error) {
	tags, err := ResolveTags(st)
	if err != nil {
		return false, err
	}
	req, err := st.OpenMessage(messageID)
	if err != nil {
		return false, err
	}
	appt, ok := findCalendarByUID(st, tags.UID, uidOf(req.Props, tags))
	if !ok {
		return true, nil
	}
	props, err := st.GetMessageProperties(appt, mapi.PrSentRepresentingSmtpAddress)
	if err != nil {
		return false, err
	}
	return sameAddress(propStr(props, mapi.PrSentRepresentingSmtpAddress), sender), nil
}

// appointmentAnswerable checks a calendar item's PidLidAppointmentStateFlags
// ([MS-OXOCAL] 2.2.1.10): only a meeting received as an invitation has an
// organizer to answer, and a canceled one has nothing left to answer.
func appointmentAnswerable(state int32) error {
	switch {
	case state&asfCanceled != 0:
		return ErrCanceled
	case state&asfReceived == 0:
		return ErrOrganizer
	}
	return nil
}

// Tags are the meeting-workflow named-property tags resolved against a mailbox once
// per response.
type Tags struct {
	Resp, Reply, State, Busy, UID mapi.PropTag
}

// ResolveTags resolves (allocating when absent) the meeting-workflow named tags.
func ResolveTags(st *objectstore.Store) (Tags, error) {
	ids, err := st.GetNamedPropIDs(true, []mapi.PropertyName{
		mapi.NameResponseStatus,
		mapi.NameAppointmentReplyTime,
		mapi.NameAppointmentStateFlags,
		mapi.NameBusyStatus,
		mapi.NameICalUID,
	})
	if err != nil {
		return Tags{}, err
	}
	return Tags{
		Resp:  mapi.MakeTag(ids[0], mapi.PtLong),
		Reply: mapi.MakeTag(ids[1], mapi.PtSysTime),
		State: mapi.MakeTag(ids[2], mapi.PtLong),
		Busy:  mapi.MakeTag(ids[3], mapi.PtLong),
		UID:   mapi.MakeTag(ids[4], mapi.PtUnicode),
	}, nil
}

// Respond records an ATTENDEE'S OWN response to the meeting request at messageID:
// it stamps the request as responded, files the appointment in the Calendar for an
// accept or tentative (declining files none), and, when send is set, notifies the
// organizer with an iTIP REPLY routed from sender. It returns the message id of the
// filed Calendar appointment (0 when declined). sender is the responder's address;
// accounts and spool route the organizer notification.
//
// It is the path a person took, which is what lets it clear the request mail when
// the mailbox asked for that. A response the SERVER decided goes through
// respondAutomatically instead.
func Respond(st *objectstore.Store, accounts directory.Accounts, spool *relay.Spool, sender string, messageID int64, response int32, send bool) (int64, error) {
	return respond(st, accounts, spool, identity{attendee: sender, actor: sender}, messageID, response, Reply{Send: send}, true)
}

// Reply is what the organizer receives with a response.
type Reply struct {
	// Send notifies the organizer; without it the response is only recorded.
	Send bool
	// Body is the text the attendee wrote, HTML when HTML is set. An empty Body
	// sends the response with no body: the invitation's own text is not repeated.
	Body string
	HTML bool
	// Proposal is a new time the attendee asks for, or nil.
	Proposal *Proposal
	// Comment is attached as the RFC 5545 COMMENT property on the outgoing iTIP
	// REPLY VEVENT (used for partial recurring conflict summaries).
	Comment string
	// Instance is the original start of the one occurrence of a series the
	// response is for. The zero time answers the whole meeting.
	Instance time.Time
	// SentCopy receives the response as it went out, for the caller to file in
	// its own Sent Items the way every send path keeps what it sent. It is not
	// called when nothing was sent, nor when the mailbox the response went out in
	// the name of filed the only copy. Nil keeps no copy.
	SentCopy func(raw []byte)
}

// RespondWith is Respond with the message the attendee sends the organizer.
func RespondWith(st *objectstore.Store, accounts directory.Accounts, spool *relay.Spool, sender string, messageID int64, response int32, reply Reply) (int64, error) {
	return respond(st, accounts, spool, identity{attendee: sender, actor: sender}, messageID, response, reply, true)
}

// RespondOnBehalf is Respond for a delegate answering in the attendee's mailbox:
// the response is from the attendee and names the delegate as its sender, the way
// mail sent on behalf of someone does, and the iTIP REPLY names the delegate in the
// attendee's SENT-BY. The caller has authorized the delegate to send for the
// attendee; a send-as grant passes the attendee as both.
func RespondOnBehalf(st *objectstore.Store, accounts directory.Accounts, spool *relay.Spool, attendee, delegate string, messageID int64, response int32, send bool) (int64, error) {
	return RespondOnBehalfWith(st, accounts, spool, attendee, delegate, messageID, response, Reply{Send: send})
}

// RespondOnBehalfWith is RespondOnBehalf with the message the organizer receives.
func RespondOnBehalfWith(st *objectstore.Store, accounts directory.Accounts, spool *relay.Spool, attendee, delegate string, messageID int64, response int32, reply Reply) (int64, error) {
	return respond(st, accounts, spool, identity{attendee: attendee, actor: delegate}, messageID, response, reply, true)
}

// identity is who a response is from: the attendee the invitation reached, and
// the actor who submitted the answer, a delegate or the attendee itself.
type identity struct {
	attendee, actor string
}

// respondAutomatically records a response the server decided on the mailbox's
// behalf. It never clears the request mail: the reader has not seen the invitation
// yet, and a message that disappears without anyone acting on it is one they can
// no longer find.
func respondAutomaticallyWithFile(st *objectstore.Store, accounts directory.Accounts, spool *relay.Spool, sender string, messageID int64, response int32, reply Reply, fileReq *oxcmail.Message) (int64, error) {
	return respondWithFile(st, accounts, spool, identity{attendee: sender, actor: sender}, messageID, response, reply, false, fileReq)
}

func respond(st *objectstore.Store, accounts directory.Accounts, spool *relay.Spool, who identity, messageID int64, response int32, reply Reply, userAction bool) (int64, error) {
	return respondWithFile(st, accounts, spool, who, messageID, response, reply, userAction, nil)
}

func respondWithFile(st *objectstore.Store, accounts directory.Accounts, spool *relay.Spool, who identity, messageID int64, response int32, reply Reply, userAction bool, fileReq *oxcmail.Message) (int64, error) {
	tags, err := ResolveTags(st)
	if err != nil {
		return 0, err
	}
	req, err := openAnswerable(st, messageID, tags)
	if err != nil {
		return 0, err
	}
	if !reply.Instance.IsZero() {
		return respondToInstance(st, accounts, spool, who, req, response, reply)
	}
	now := mapi.UnixToNTTime(time.Now())
	if err := st.ModifyMessageProperties(messageID, mapi.PropertyValues{
		{Tag: tags.Resp, Value: response},
		{Tag: tags.Reply, Value: now},
		{Tag: tags.State, Value: asfMeeting | asfReceived},
		{Tag: tags.Busy, Value: meetingBusy(response)},
	}); err != nil {
		return 0, err
	}
	calendarID, err := applyResponseToCalendar(st, req, fileReq, tags, response, now)
	if err != nil {
		return 0, err
	}
	if reply.Send {
		if err := notifyOrganizer(st, accounts, spool, who, req, response, reply); err != nil {
			return 0, err
		}
	}
	clearAnsweredRequest(st, req, tags, messageID, userAction)
	return calendarID, nil
}

func applyResponseToCalendar(st *objectstore.Store, req, fileReq *oxcmail.Message, tags Tags, response int32, now uint64) (int64, error) {
	if response == ResponseDeclined {
		return 0, removeAppointment(st, req, tags)
	}
	target := req
	if fileReq != nil {
		target = fileReq
	}
	return file(st, target, tags, response, now)
}

// clearAnsweredRequest takes the answered request out of the Inbox, but only for
// a response the reader gave. A response the server decided leaves the mail where
// the reader can still find it.
func clearAnsweredRequest(st *objectstore.Store, req *oxcmail.Message, tags Tags, messageID int64, userAction bool) {
	if !userAction {
		return
	}
	if err := removeRequestMail(st, req, tags, messageID); err != nil {
		st.LogSwallowedError("meeting.remove-request", err)
	}
}

// requestClass is the message class a delivered meeting invitation carries.
const requestClass = "IPM.Schedule.Meeting.Request"

// removeHook fails the request cleanup on demand, so a test can prove a failure
// there does not fail the response. Production never assigns it; it mirrors the
// seams the object store keeps on its backup and regeneration paths.
var removeHook func() error

// removeRequestMail takes the answered request out of the Inbox when the mailbox
// asks for it, the way Outlook's "delete meeting requests and notifications from
// Inbox after responding" option does. It moves the mail to Deleted Items rather
// than deleting it, so the response stays recoverable from the folder a user looks
// in first. A mailbox that has not turned the setting on keeps the request.
//
// The answered object is NOT always the request. Responding from the calendar
// answers the appointment, so the request the user is done with has to be found in
// the Inbox by the meeting's UID; moving the answered object itself would file the
// appointment away. Responding from the mail view answers the request directly and
// moves that message.
func removeRequestMail(st *objectstore.Store, answered *oxcmail.Message, tags Tags, messageID int64) error {
	if removeHook != nil {
		if err := removeHook(); err != nil {
			return err
		}
	}
	cfg, err := st.GetMeetingConfig()
	if err != nil || !cfg.RemoveRequestOnResponse {
		return err
	}
	if propStr(answered.Props, mapi.PrMessageClass) == requestClass {
		return fileAway(st, messageID)
	}
	// Every invitation for this meeting, not just the first: an organizer who
	// updates a meeting sends another one, so the Inbox can hold several, and
	// leaving the rest is the state this setting exists to avoid.
	var errs []error
	for _, id := range findRequestsByUID(st, tags.UID, uidOf(answered.Props, tags)) {
		if err := fileAway(st, id); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// fileAway moves one message to Deleted Items. A message with no IMAP index entry
// has no (folder, UID) to move and is left alone, and so is one already in Deleted
// Items, because moving a message onto itself would allocate a new UID for nothing.
func fileAway(st *objectstore.Store, messageID int64) error {
	folderID, uid, ok, err := st.MessageIndexLocation(messageID)
	if err != nil || !ok || folderID == int64(mapi.PrivateFIDDeletedItems) {
		return err
	}
	_, err = st.MoveMessage(folderID, uid, int64(mapi.PrivateFIDDeletedItems))
	return err
}

// findRequestsByUID returns every Inbox meeting request carrying the given
// iCalendar UID, the counterpart of findCalendarByUID. It matches the request class
// only, so a response or a cancellation sharing the UID is left where it is. An
// empty UID matches nothing.
func findRequestsByUID(st *objectstore.Store, uidTag mapi.PropTag, uid string) []int64 {
	if uid == "" {
		return nil
	}
	objs, err := st.ListFolderObjects(int64(mapi.PrivateFIDInbox))
	if err != nil {
		return nil
	}
	var out []int64
	for _, obj := range objs {
		pv, err := st.GetMessageProperties(obj.ID, uidTag, mapi.PrMessageClass)
		if err != nil {
			continue
		}
		if propStr(pv, mapi.PrMessageClass) != requestClass {
			continue
		}
		if v, ok := pv.Get(uidTag); ok {
			if s, isStr := v.(string); isStr && s == uid {
				out = append(out, obj.ID)
			}
		}
	}
	return out
}

// file files (or, matched by iCalendar UID, updates) the Calendar appointment for an
// accepted/tentative meeting from the request's own properties, re-classed and
// carrying the response stamps. It returns the appointment's message id.
func file(st *objectstore.Store, req *oxcmail.Message, tags Tags, response int32, now uint64) (int64, error) {
	cal := stripInboundCruft(req.Props)
	cal.Set(mapi.PrMessageClass, "IPM.Appointment")
	cal.Set(tags.Resp, response)
	cal.Set(tags.Reply, now)
	cal.Set(tags.State, asfMeeting|asfReceived)
	cal.Set(tags.Busy, meetingBusy(response))

	existing, ok := findCalendarByUID(st, tags.UID, uidOf(req.Props, tags))
	if !ok {
		// Nothing to fold an occurrence into: the attendee was invited to this
		// instance alone, so it becomes its own appointment.
		return st.CreateMessage(int64(mapi.PrivateFIDCalendar), &oxcmail.Message{Props: cal})
	}
	if done, err := foldOccurrence(st, existing, req); done {
		return existing, err
	}
	return existing, st.ModifyMessageProperties(existing, cal)
}

// foldOccurrence folds an update for ONE instance of a series into the stored
// series, rather than letting it overwrite the series it shares a UID with. A
// series and its exceptions are one calendar object, so the update belongs inside
// the stored object as an override; writing its properties over the master would
// replace the series body with a single instance and move the series start.
//
// done is false when the request is not an occurrence update, or the stored item is
// not a series, so the caller files it the usual way. A stored series the update
// cannot be folded into is left untouched and the failure is recorded, because
// destroying the series is the thing this avoids.
func foldOccurrence(st *objectstore.Store, existing int64, req *oxcmail.Message) (done bool, err error) {
	update, hasICal := icalOf(req.Props)
	if !isOccurrenceRequest(st, req, update, hasICal) {
		return false, nil
	}
	stored, ok := storedICal(st, existing)
	if !ok || !hasICal {
		// A series a MAPI client wrote keeps its exceptions in the recurrence blob,
		// which only that client edits; writing the occurrence over it would replace
		// the series with one instance.
		if isSeries(st, existing) {
			st.LogSwallowedError("meeting.fold-occurrence", errFoldRefused)
			return true, nil
		}
		return false, nil
	}
	merged, ok := oxcical.MergeOverride(stored, update)
	if !ok {
		st.LogSwallowedError("meeting.fold-occurrence", errFoldRefused)
		return true, nil // the stored series stays as it is
	}
	return true, st.ModifyMessageProperties(existing, withRecurrence(st, mapi.PropertyValues{
		{Tag: mapi.PrIcalOriginal, Value: merged},
	}, merged))
}

// isOccurrenceRequest reports whether a request names one instance of a series:
// its iCalendar carries a RECURRENCE-ID, or, without an iCalendar, its
// PidLidGlobalObjectId carries the instance date, which is zero on a series
// ([MS-OXOCAL] 2.2.1.27).
func isOccurrenceRequest(st *objectstore.Store, req *oxcmail.Message, update []byte, hasICal bool) bool {
	if hasICal {
		_, ok := oxcical.OccurrenceInstant(update)
		return ok
	}
	ids, err := st.GetNamedPropIDs(false, []mapi.PropertyName{mapi.NameGlobalObjectId})
	if err != nil || ids[0] == 0 {
		return false
	}
	v, ok := req.Props.Get(mapi.MakeTag(ids[0], mapi.PtBinary))
	if !ok {
		return false
	}
	goid, ok := v.([]byte)
	return ok && len(goid) >= 20 && (goid[16] != 0 || goid[17] != 0 || goid[18] != 0 || goid[19] != 0)
}

// isSeries reports whether a stored calendar item carries a recurrence pattern.
func isSeries(st *objectstore.Store, id int64) bool {
	ids, err := st.GetNamedPropIDs(false, []mapi.PropertyName{mapi.NameAppointmentRecur})
	if err != nil || ids[0] == 0 {
		return false
	}
	tag := mapi.MakeTag(ids[0], mapi.PtBinary)
	pv, err := st.GetMessageProperties(id, tag)
	if err != nil {
		st.LogSwallowedError("meeting.read-recurrence", err)
		return false
	}
	return pv.Has(tag)
}

// errFoldRefused reports an occurrence update that could not be folded into the
// series it names.
var errFoldRefused = errors.New("meeting: occurrence update does not fold into the stored series")

// icalOf returns the verbatim iCalendar a recurring scheduling message carries.
func icalOf(props mapi.PropertyValues) ([]byte, bool) {
	v, ok := props.Get(mapi.PrIcalOriginal)
	if !ok {
		return nil, false
	}
	raw, ok := v.([]byte)
	return raw, ok && len(raw) > 0
}

// storedICal reads the verbatim iCalendar of a stored calendar item.
func storedICal(st *objectstore.Store, id int64) ([]byte, bool) {
	pv, err := st.GetMessageProperties(id, mapi.PrIcalOriginal)
	if err != nil {
		st.LogSwallowedError("meeting.read-stored-ical", err)
		return nil, false
	}
	return icalOf(pv)
}

// removeAppointment deletes the Calendar appointment a prior accept or tentative
// filed for the meeting request, matched by its iCalendar UID. A request with no
// filed appointment (or no UID) removes nothing.
func removeAppointment(st *objectstore.Store, req *oxcmail.Message, tags Tags) error {
	existing, ok := findCalendarByUID(st, tags.UID, uidOf(req.Props, tags))
	if !ok {
		return nil
	}
	if done, err := cancelOccurrence(st, existing, req); done {
		return err
	}
	return st.SoftDeleteObject(existing)
}

// cancelOccurrence excludes ONE instance from a stored series instead of deleting
// the appointment: a cancellation for one occurrence carries the series UID, so
// deleting what that UID matches would take the whole series with it.
//
// done is false when the cancellation is not for one occurrence, or the stored item
// is not a series, so the caller deletes the appointment as before.
func cancelOccurrence(st *objectstore.Store, existing int64, req *oxcmail.Message) (done bool, err error) {
	cancel, hasICal := icalOf(req.Props)
	if !isOccurrenceRequest(st, req, cancel, hasICal) {
		return false, nil
	}
	// isOccurrenceRequest has checked the instant of a request that carries an
	// iCalendar, so known is false only for a MAPI request without one.
	at, known := oxcical.OccurrenceInstant(cancel)
	stored, ok := storedICal(st, existing)
	if !ok || !known {
		// A MAPI client's series: deleting it would take every other instance with
		// the one this names. With the instant known, the instance leaves the
		// recurrence blob; without one it is left for that client to edit.
		if !isSeries(st, existing) {
			return false, nil
		}
		if !known {
			st.LogSwallowedError("meeting.cancel-occurrence", errFoldRefused)
			return true, nil
		}
		return true, removeBlobInstance(st, existing, at)
	}
	trimmed, ok := oxcical.CancelOccurrence(stored, at)
	if !ok {
		return false, nil // not a series: the stored item IS that occurrence
	}
	return true, st.ModifyMessageProperties(existing, withRecurrence(st, mapi.PropertyValues{
		{Tag: mapi.PrIcalOriginal, Value: trimmed},
	}, trimmed))
}

// withRecurrence adds to update the PidLidAppointmentRecur blob of a series body
// changed in place, so a MAPI client reads the same occurrences the iCalendar now
// holds. A body that is not a series, or a tag that cannot be resolved, leaves the
// update as it is; the failure to resolve is recorded, because the iCalendar is
// still written.
func withRecurrence(st *objectstore.Store, update mapi.PropertyValues, ical []byte) mapi.PropertyValues {
	blob, ok := oxcical.RecurrenceBlob(ical)
	if !ok {
		return update
	}
	ids, err := st.GetNamedPropIDs(true, []mapi.PropertyName{mapi.NameAppointmentRecur})
	if err != nil {
		st.LogSwallowedError("meeting.recurrence-tag", err)
		return update
	}
	update.Set(mapi.MakeTag(ids[0], mapi.PtBinary), blob)
	return update
}

// removeBlobInstance removes the occurrence generated at at from a series whose
// recurrence lives in its PidLidAppointmentRecur blob alone, the form a MAPI client
// writes, so the series keeps that form.
func removeBlobInstance(st *objectstore.Store, id int64, at time.Time) error {
	msg, err := st.OpenMessage(id)
	if err != nil {
		return err
	}
	blob, ok, err := oxcical.EditRecurrenceBlob(msg, oxcical.Options{Resolver: st.GetNamedPropIDs}, at, nil)
	if err != nil {
		return err
	}
	if !ok {
		// A pattern this package cannot decode is left as the client wrote it.
		st.LogSwallowedError("meeting.remove-instance", errFoldRefused)
		return nil
	}
	ids, err := st.GetNamedPropIDs(true, []mapi.PropertyName{mapi.NameAppointmentRecur})
	if err != nil {
		return err
	}
	return st.ModifyMessageProperties(id, mapi.PropertyValues{{Tag: mapi.MakeTag(ids[0], mapi.PtBinary), Value: blob}})
}

// ReplaceSeries writes an edited series body over a stored calendar item in place,
// with the recurrence blob a MAPI client reads the same occurrences from.
func ReplaceSeries(st *objectstore.Store, id int64, ical []byte) error {
	return st.ModifyMessageProperties(id, withRecurrence(st, mapi.PropertyValues{{Tag: mapi.PrIcalOriginal, Value: ical}}, ical))
}

// uidOf reads the iCalendar UID a scheduling message carries, or "".
func uidOf(props mapi.PropertyValues, tags Tags) string {
	return propStr(props, tags.UID)
}

// inboundCruft is the set of inbound-mail properties that must not ride along when a
// delivered request is reshaped into a derived object: a filed appointment and an
// organizer response are new messages, not the email that carried the invitation.
// In particular the request's Message-ID must be dropped so the response mints its
// own (two messages may not share one), and the verbatim transport headers and
// threading have no place on either.
var inboundCruft = []mapi.PropTag{
	mapi.PrInternetMessageID,
	mapi.PrInternetReferences,
	mapi.PrInReplyToID,
	mapi.PrTransportMessageHeaders,
}

// stripInboundCruft copies props with the inbound-mail cruft removed.
func stripInboundCruft(props mapi.PropertyValues) mapi.PropertyValues {
	out := make(mapi.PropertyValues, 0, len(props))
	for _, pv := range props {
		if !slices.Contains(inboundCruft, pv.Tag) {
			out = append(out, pv)
		}
	}
	return out
}

// notifyOrganizer sends the organizer an iTIP REPLY for the response: the request is
// reshaped into a response message (re-classed, with the attendee as the
// representing identity and the actor as the sender, so the From header and the
// REPLY's ATTENDEE name the attendee, a delegate's answer names the delegate in
// Sender and in SENT-BY, and the one recipient, the organizer, becomes the
// ORGANIZER), rendered to an iCalendar REPLY carried as a text/calendar part, and
// routed like any submission from the actor. The attendee is the mailbox the
// request reached, the address it reached it at when the server answers
// automatically. An organizer that did not request a response is not told.
func notifyOrganizer(st *objectstore.Store, accounts directory.Accounts, spool *relay.Spool, who identity, req *oxcmail.Message, response int32, reply Reply) error {
	organizer := propStr(req.Props, mapi.PrSentRepresentingSmtpAddress)
	if organizer == "" {
		organizer = propStr(req.Props, mapi.PrSenderSmtpAddress)
	}
	if organizer == "" || !responseRequested(req.Props) {
		return nil
	}

	organizerName := propStr(req.Props, mapi.PrSentRepresentingName)

	resp := withReplyBody(stripInboundCruft(req.Props), reply)
	resp.Set(mapi.PrMessageClass, responseClass(response))
	// The actor submitted the answer: the attendee itself, or a delegate answering
	// in its mailbox, whom the Sender header and the attendee's SENT-BY name.
	resp.Set(mapi.PrSenderSmtpAddress, who.actor)
	resp.Set(mapi.PrSenderEmailAddress, who.actor)
	resp.Set(mapi.PrSenderAddrType, "SMTP")
	// The response is FROM the attendee, so the attendee is the representing
	// identity. Leaving the request's organizer there made the reply's From header
	// name the organizer: the organizer received a reply apparently from themselves,
	// it failed DMARC alignment for their domain, and any sender could have hermEX
	// emit mail from an address of their choosing by putting it on a request.
	resp.Set(mapi.PrSentRepresentingSmtpAddress, who.attendee)
	resp.Set(mapi.PrSentRepresentingEmailAddress, who.attendee)
	resp.Set(mapi.PrSentRepresentingAddrType, "SMTP")
	// Cleared rather than left: the request's values are the organizer's display
	// name, and carrying them over would label the attendee's or the delegate's own
	// address with it.
	resp.Set(mapi.PrSentRepresentingName, "")
	resp.Set(mapi.PrSenderName, "")
	setResponseSubject(&resp, req.Props, response)
	if err := proposeTime(st, &resp, reply.Proposal); err != nil {
		return err
	}
	now := mapi.UnixToNTTime(time.Now())
	resp.Set(mapi.PrClientSubmitTime, now)
	// The REPLY's DTSTAMP is when the attendee sent it ([MS-OXCICAL] DTSTAMP), which
	// is what lets the organizer keep the newest of several answers (RFC 5546 2.1.5).
	if err := setAttendeeCriticalChange(st, &resp, now); err != nil {
		return err
	}

	respMsg := &oxcmail.Message{
		Props: resp,
		Recipients: []mapi.PropertyValues{{
			{Tag: mapi.PrRecipientType, Value: int32(mapi.RecipTo)},
			{Tag: mapi.PrSmtpAddress, Value: organizer},
			{Tag: mapi.PrDisplayName, Value: organizerName},
		}},
	}

	ical, err := oxcical.Export(respMsg, oxcical.Options{Resolver: st.GetNamedPropIDs})
	if err != nil {
		return err
	}
	if reply.Comment != "" {
		if withComment, ok := oxcical.WithComment(ical, reply.Comment); ok {
			ical = withComment
		}
	}
	oxcmail.EnsureMessageID(&respMsg.Props)
	raw, err := oxcmail.Export(respMsg, oxcmail.Options{Resolver: st.GetNamedPropIDs, CalendarBody: ical, CalendarMethod: "REPLY"})
	if err != nil {
		return err
	}
	return sendResponse(accounts, spool, who.actor, organizer, raw, reply.SentCopy)
}

// sendResponse routes a response to the organizer from the actor and hands the
// caller the copy it keeps, unless the mailbox the response was sent in the name of
// filed the only one.
func sendResponse(accounts directory.Accounts, spool *relay.Spool, actor, organizer string, raw []byte, sentCopy func([]byte)) error {
	_, keepOwnCopy, err := mta.SendAndRelay(accounts, spool, actor, []string{organizer}, raw, time.Now())
	if err != nil {
		return err
	}
	if keepOwnCopy && sentCopy != nil {
		sentCopy(raw)
	}
	return nil
}

// bodyTags are every representation of a message body.
var bodyTags = []mapi.PropTag{mapi.PrBody, mapi.PrBodyA, mapi.PrHTML, mapi.PrRTFCompressed}

// withReplyBody replaces the request's body with the attendee's own text. The
// invitation text is the organizer's, and sending it back to them says nothing.
func withReplyBody(props mapi.PropertyValues, reply Reply) mapi.PropertyValues {
	props = slices.DeleteFunc(props, func(pv mapi.TaggedPropVal) bool {
		return slices.Contains(bodyTags, pv.Tag)
	})
	switch {
	case reply.Body == "":
	case reply.HTML:
		props.Set(mapi.PrHTML, []byte(reply.Body))
	default:
		props.Set(mapi.PrBody, reply.Body)
	}
	return props
}

// setAttendeeCriticalChange records when an attendee sent a response.
func setAttendeeCriticalChange(st *objectstore.Store, props *mapi.PropertyValues, at uint64) error {
	ids, err := st.GetNamedPropIDs(true, []mapi.PropertyName{mapi.NameAttendeeCriticalChange})
	if err != nil {
		return err
	}
	if ids[0] != 0 {
		props.Set(mapi.MakeTag(ids[0], mapi.PtSysTime), at)
	}
	return nil
}

// meetingBusy maps a response to the free/busy the resulting appointment shows.
func meetingBusy(response int32) int32 {
	switch response {
	case ResponseAccepted:
		return busyBusy
	case ResponseTentative:
		return busyTentative
	default:
		return busyFree
	}
}

// responseClass maps a response to the meeting-response message class oxcical reads
// to emit the REPLY's PARTSTAT.
func responseClass(response int32) string {
	switch response {
	case ResponseAccepted:
		return "IPM.Schedule.Meeting.Resp.Pos"
	case ResponseTentative:
		return "IPM.Schedule.Meeting.Resp.Tent"
	default:
		return "IPM.Schedule.Meeting.Resp.Neg"
	}
}

// setResponseSubject gives a response the meeting's subject under the prefix that
// names the answer: a Meeting Response object carries PidTagSubjectPrefix
// "Accepted: " and the meeting's PidTagNormalizedSubject ([MS-OXOCAL] Accepting the
// Meeting Request). All three subject properties are written because a response
// copies the request's prefix and normalized subject, and the outgoing Subject
// header is built from those two whenever a message has both, so setting the full
// subject alone sent the response under the request's own subject.
func setResponseSubject(resp *mapi.PropertyValues, req mapi.PropertyValues, response int32) {
	prefix, topic := responsePrefix(response), normalizedSubject(req)
	resp.Set(mapi.PrSubjectPrefix, prefix)
	resp.Set(mapi.PrNormalizedSubject, topic)
	resp.Set(mapi.PrSubject, prefix+topic)
}

// normalizedSubject is a message's subject without its prefix, so a forwarded
// request is answered under the meeting's subject. A message that stores no
// normalized subject gives its whole subject.
func normalizedSubject(props mapi.PropertyValues) string {
	if s := propStr(props, mapi.PrNormalizedSubject); s != "" {
		return s
	}
	return propStr(props, mapi.PrSubject)
}

// responsePrefix is the human-readable subject prefix Exchange clients show for a
// meeting response.
func responsePrefix(response int32) string {
	switch response {
	case ResponseAccepted:
		return "Accepted: "
	case ResponseTentative:
		return "Tentative: "
	default:
		return "Declined: "
	}
}

// responseRequested reports whether the organizer wants a response, true unless
// PR_RESPONSE_REQUESTED is explicitly false.
func responseRequested(props mapi.PropertyValues) bool {
	if v, ok := props.Get(mapi.PrResponseRequested); ok {
		if b, ok := v.(bool); ok {
			return b
		}
	}
	return true
}

// findCalendarByUID returns the message id of a Calendar item carrying the given
// iCalendar UID, so re-responding to a meeting updates its appointment rather than
// filing a duplicate. An empty UID matches nothing.
func findCalendarByUID(st *objectstore.Store, uidTag mapi.PropTag, uid string) (int64, bool) {
	if uid == "" {
		return 0, false
	}
	// The store resolves the match. Listing the calendar and reading the property
	// back one object at a time costs a query per appointment to find one of them,
	// and this runs on the delivery path for every inbound meeting message.
	id, found, err := st.FindObjectByProperty(int64(mapi.PrivateFIDCalendar), uidTag, uid)
	if err != nil {
		st.LogSwallowedError("meeting.find-by-uid", err)
		return 0, false
	}
	if found {
		return id, true
	}
	return findCalendarByGlobalObjectID(st, uid)
}

// findCalendarByGlobalObjectID matches a meeting a MAPI client (Outlook) organized.
// Such a meeting carries no iCalendar UID property, only its global object id, and
// the UID every response names is exported from that id, so the id is derived back
// from the UID and looked up instead, in every form a writer may have stored it.
func findCalendarByGlobalObjectID(st *objectstore.Store, uid string) (int64, bool) {
	ids, err := st.GetNamedPropIDs(false, []mapi.PropertyName{mapi.NameGlobalObjectId})
	if err != nil {
		st.LogSwallowedError("meeting.find-by-goid", err)
		return 0, false
	}
	if ids[0] == 0 {
		return 0, false
	}
	tag := mapi.MakeTag(ids[0], mapi.PtBinary)
	for _, goid := range oxcical.GlobalObjectIDForms(uid) {
		id, found, err := st.FindObjectByProperty(int64(mapi.PrivateFIDCalendar), tag, goid)
		if err != nil {
			st.LogSwallowedError("meeting.find-by-goid", err)
			return 0, false
		}
		if found {
			return id, true
		}
	}
	return 0, false
}

// ApplyReply processes an incoming iTIP REPLY on the organizer's side: it locates
// the organizer's calendar event by the REPLY's iCalendar UID, finds the attendee
// (recipient) by SMTP address, and updates that recipient's PidLidResponseStatus
// to the response the attendee sent (accepted/tentative/declined). This is the
// data the organizer's TrackingTab reads. A counter proposal (p non-nil) is also
// recorded on the attendee and the meeting, and a plain response withdraws an
// earlier one (trackProposal). It is a no-op (returns nil) when the event or the
// attendee is not found, so a stray REPLY never fails delivery.
//
// sent is when the attendee sent the response (its PidLidAttendeeCriticalChange),
// 0 when the response does not say. A response older than the one already
// recorded for the attendee is not recorded: replies can arrive out of order, and
// the organizer keeps the newest ([MS-OXOCAL] 3.1.4.8.5.2; RFC 5546 2.1.5).
func ApplyReply(st *objectstore.Store, tags Tags, uid, attendeeEmail string, response int32, p *Proposal, sent uint64) error {
	eventID, ok := findCalendarByUID(st, tags.UID, uid)
	if !ok {
		return nil
	}
	recipID, ok, err := attendeeRecipient(st, eventID, attendeeEmail)
	if err != nil || !ok {
		return err
	}
	if stale, err := olderThanRecorded(st, recipID, sent); err != nil || stale {
		return err
	}
	var props mapi.PropertyValues
	props.Set(tags.Resp, response)
	// Outlook's tracking view reads the response from PidTagRecipientTrackStatus,
	// whose values are the response codes ([MS-OXOCAL] 2.2.4.10.2, 3.1.4.8.5.2).
	props.Set(mapi.PrRecipientTrackStatus, response)
	if sent != 0 {
		props.Set(mapi.PrRecipientTrackStatusTime, sent)
	}
	if err := st.SetRecipientProperties(recipID, props); err != nil {
		return err
	}
	return trackProposal(st, eventID, recipID, p)
}

// olderThanRecorded reports whether a response sent at sent predates the one
// already recorded on the attendee's row. A response that does not say when it
// was sent is never older.
func olderThanRecorded(st *objectstore.Store, recipID int64, sent uint64) (bool, error) {
	if sent == 0 {
		return false, nil
	}
	row, err := st.GetRecipientProperties(recipID, mapi.PrRecipientTrackStatusTime)
	if err != nil {
		return false, err
	}
	recorded, ok := sysTime(row, mapi.PrRecipientTrackStatusTime)
	return ok && recorded > sent, nil
}

// attendeeRecipient finds the recipient row of the meeting whose SMTP address is
// the attendee's.
func attendeeRecipient(st *objectstore.Store, eventID int64, attendeeEmail string) (int64, bool, error) {
	recipients, err := st.ListRecipients(eventID)
	if err != nil {
		return 0, false, err
	}
	target := strings.ToLower(strings.TrimSpace(attendeeEmail))
	for _, r := range recipients {
		if strings.ToLower(strings.TrimSpace(r.SmtpAddress)) == target && target != "" {
			return r.ID, true, nil
		}
	}
	return 0, false, nil
}

// propStr reads a string-valued property, or "".
func propStr(props mapi.PropertyValues, tag mapi.PropTag) string {
	if v, ok := props.Get(tag); ok {
		if s, isStr := v.(string); isStr {
			return s
		}
	}
	return ""
}
