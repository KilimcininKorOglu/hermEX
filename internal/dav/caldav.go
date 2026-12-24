package dav

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcical"
	"hermex/internal/oxcmail"
	"hermex/internal/oxtask"
	"hermex/internal/serve"
)

// DefaultMaxICal caps a calendar PUT body; an event, even a recurring one preserved
// verbatim, is far smaller. It is the fallback when no operator limit is set.
const DefaultMaxICal = 4 << 20

// icalOptions adapts the store's named-property allocator to oxcical.
func icalOptions(st *objectstore.Store) oxcical.Options {
	return oxcical.Options{Resolver: st.GetNamedPropIDs}
}

// handleCalGet serves a calendar object as an iCalendar text. HEAD returns the
// same headers with no body. It mirrors handleGet for the Calendar folder.
func (s *Server) handleCalGet(w http.ResponseWriter, r *http.Request, caller, mailbox string) {
	st, fid, name, ok := s.openObjectCollection(w, r, mailbox, calTarget, false)
	if !ok {
		return
	}
	defer s.closeStore(st)

	obj, found, err := findObjectByName(st, fid, ".ics", name)
	if err != nil {
		s.davError(w, err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	dp := classify(r.URL.Path)
	if !canViewDAVObject(st, dp.user, caller, obj.ID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	msg, err := st.OpenMessage(obj.ID)
	if err != nil {
		s.davError(w, err, http.StatusInternalServerError)
		return
	}
	ics, err := exportCalObjectForUser(st, fid, obj.ID, msg, name, dp.user)
	if err != nil {
		s.davError(w, err, http.StatusInternalServerError)
		return
	}
	writeCalGetHeaders(w, r, obj.ChangeNumber, eventsCollection(fid) && msgIsScheduling(msg))
	if omitStandardTimezones(r) {
		ics = oxcical.StripStandardVTimezones(ics)
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	// The daemon stamps X-Content-Type-Options: nosniff and the Content-Type is set
	// explicitly, so the bytes are never interpreted as a document.
	s.writeBody(w, ics)
}

func writeCalGetHeaders(w http.ResponseWriter, r *http.Request, changeNum uint64, scheduling bool) {
	w.Header().Set("Content-Type", "text/calendar; charset=utf-8")
	w.Header().Set("ETag", etag(changeNum))
	w.Header().Set("Cache-Control", objectCacheControl)
	w.Header().Add("Vary", "CalDAV-Timezones")
	if scheduling && r != nil {
		w.Header().Set("Schedule-Tag", scheduleTag(changeNum))
	}
}

// exportCalObject serializes a stored object as the iCalendar its collection
// serves: VTODO from the shared task model in Tasks, VJOURNAL from the verbatim
// stored source in Journal, and VEVENT elsewhere.
func exportCalObject(st *objectstore.Store, fid int64, msg *oxcmail.Message, name string) ([]byte, error) {
	switch fid {
	case int64(mapi.PrivateFIDTasks):
		tk, err := oxtask.FromProps(msg.Props, st.GetNamedPropIDs)
		if err != nil {
			return nil, err
		}
		uid, err := taskUID(st, msg, name)
		if err != nil {
			return nil, err
		}
		return oxcical.ExportVTODO(tk, uid, time.Time{}), nil
	case int64(mapi.PrivateFIDJournal):
		return oxcical.ExportVJournal(msg, name), nil
	}
	return oxcical.Export(msg, icalOptions(st))
}

// handleCalPut creates or replaces a calendar object from an iCalendar body. It
// honors If-None-Match: * (create-only) and If-Match (replace-guard), responding
// 201 on create and 204 on replace with the new ETag. Mirrors handlePut.
func (s *Server) handleCalPut(w http.ResponseWriter, r *http.Request, user, mailbox string) {
	st, fid, name, ok := s.openObjectCollection(w, r, mailbox, calTarget, true)
	if !ok {
		return
	}
	defer s.closeStore(st)

	existing, found, err := findObjectByName(st, fid, ".ics", name)
	if err != nil {
		s.davError(w, err, http.StatusInternalServerError)
		return
	}
	if failure, status := calPutPrecondition(r, existing, found); failure != "" {
		http.Error(w, failure, status)
		return
	}
	s.storeCalPut(w, r, st, fid, user, name, existing, found)
}

func (s *Server) storeCalPut(w http.ResponseWriter, r *http.Request, st *objectstore.Store, fid int64, user, name string, existing objectstore.FolderObject, found bool) {
	body, incomingIDs, existingIDs, ok := s.prepareCalPutBody(w, r, st, fid, existing, found)
	if !ok {
		return
	}
	msg, oldBody, ok := s.buildCalPutMessage(w, st, fid, user, name, body, existing, found)
	if !ok {
		return
	}
	if err := replaceCalObjectWithActor(st, fid, msg, existing, found, user); err != nil {
		s.davError(w, err, http.StatusInternalServerError)
		return
	}
	if found && eventsCollection(fid) && len(existingIDs) > 0 {
		reconcileRemovedManagedAttachments(st, existing.ID, existingIDs, incomingIDs)
	}
	if created, stored := s.storedObject(st, fid, ".ics", name); stored {
		s.stampCalPutTags(w, st, created, fid, body, user, oldBody)
	}
	putDone(w, found)
}

func (s *Server) prepareCalPutBody(w http.ResponseWriter, r *http.Request, st *objectstore.Store, fid int64, existing objectstore.FolderObject, found bool) ([]byte, []string, map[string]bool, bool) {
	body, err := serve.ReadBody(r.Body, s.icalLimit())
	if err != nil {
		s.davError(w, err, http.StatusBadRequest)
		return nil, nil, nil, false
	}
	if eventsCollection(fid) {
		body = oxcical.NormalizeCalendarTimezones(body)
	}
	incomingIDs := oxcical.ExtractManagedAttachIDs(body)
	if !eventsCollection(fid) {
		return body, incomingIDs, nil, true
	}
	existingIDs, okAttach := s.validateIncomingManagedIDs(w, st, existing, found, incomingIDs)
	return body, incomingIDs, existingIDs, okAttach
}

func (s *Server) buildCalPutMessage(w http.ResponseWriter, st *objectstore.Store, fid int64, user, name string, body []byte, existing objectstore.FolderObject, found bool) (*oxcmail.Message, string, bool) {
	if eventsCollection(fid) {
		if unsupported, ok := oxcical.CheckRScales(body); !ok {
			if unsupported != "" {
				s.writeDAVError(w, http.StatusForbidden, nsCalDAV, "supported-rscale")
				return nil, "", false
			}
			http.Error(w, "invalid RRULE", http.StatusBadRequest)
			return nil, "", false
		}
	}
	msg, status, err := s.importCalendarBody(st, fid, user, body)
	if err != nil {
		s.davError(w, err, status)
		return nil, "", false
	}
	tag, err := allocStringTag(st, davResourceName)
	if err != nil {
		s.davError(w, err, http.StatusInternalServerError)
		return nil, "", false
	}
	msg.Props.Set(tag, name)
	return msg, priorCalendarBody(st, fid, existing, found), true
}

// replaceCalObjectWithActor stores a calendar PUT in place, managing the
// properties the collection's format writes and recording actor/source history.
func replaceCalObjectWithActor(st *objectstore.Store, fid int64, msg *oxcmail.Message, existing objectstore.FolderObject, found bool, actor string) error {
	managed, err := calManagedTags(st, fid)
	if err != nil {
		return err
	}
	if err := replaceObjectWithMeta(st, fid, msg, existing, found, managed, objectstore.RevisionMeta{Actor: actor, Source: "caldav"}); err != nil || !found || !eventsCollection(fid) {
		return err
	}
	return st.ReplaceRecipients(existing.ID, msg.Recipients)
}

// calManagedTags is the set of tags the import of fid's format can write: the
// task model in Tasks, the journal import in Journal, the event import elsewhere.
func calManagedTags(st *objectstore.Store, fid int64) ([]mapi.PropTag, error) {
	switch fid {
	case int64(mapi.PrivateFIDTasks):
		return taskManagedTags(st)
	case int64(mapi.PrivateFIDJournal):
		return oxcical.JournalManagedTags(icalOptions(st))
	}
	return oxcical.ManagedTags(icalOptions(st))
}

// priorCalendarBody returns the iCalendar an object held before a PUT replaced it,
// the "old" side of the implicit-scheduling diff. The Tasks (VTODO) and Journal
// (VJOURNAL) folders never schedule, so they report nothing.
func priorCalendarBody(st *objectstore.Store, fid int64, existing objectstore.FolderObject, found bool) string {
	if !found || !eventsCollection(fid) {
		return ""
	}
	body, err := calendarData(st, existing.ID)
	if err != nil {
		return ""
	}
	return body
}

// stampCalPutTags writes the ETag and, for a scheduling object, the schedule-tag
// (which changes on every direct PUT, RFC 6638 3.2.10 rule 3 / 8.2), then runs
// implicit scheduling (RFC 6638 3): the iTIP this change implies is auto-delivered.
// The diff is between the re-exported old and new forms, both normalized through
// the store, so a synthesized field (an absent DTEND filled from DTSTART, say)
// cannot read as a spurious change and re-invite everyone. Events-only and
// best-effort: the calendar write has committed, so a delivery failure is logged,
// never surfaced as a PUT error.
func (s *Server) stampCalPutTags(w http.ResponseWriter, st *objectstore.Store,
	created objectstore.FolderObject, fid int64, body []byte, user, oldBody string) {
	if created.ChangeNumber != 0 {
		w.Header().Set("ETag", etag(created.ChangeNumber))
		if eventsCollection(fid) && isSchedulingBody(string(body)) {
			w.Header().Set("Schedule-Tag", scheduleTag(created.ChangeNumber))
		}
	}
	if !eventsCollection(fid) {
		return
	}
	if newBody, err := calendarData(st, created.ID); err == nil {
		s.scheduleOnChange(user, oldBody, newBody, false)
	}
}

// calPutPrecondition evaluates the conditional headers a calendar PUT may carry.
// If-Schedule-Tag-Match is the scheduling-aware precondition (RFC 6638 8.3); when
// present it supersedes If-Match, so an inconsequential server scheduling change
// does not block the PUT. A non-empty message is the failure to report.
func calPutPrecondition(r *http.Request, existing objectstore.FolderObject, found bool) (string, int) {
	if r.Header.Get("If-None-Match") == "*" && found {
		return "already exists", http.StatusPreconditionFailed
	}
	if ism := r.Header.Get("If-Schedule-Tag-Match"); ism != "" {
		if !found || ism != scheduleTag(existing.ChangeNumber) {
			return "schedule-tag mismatch", http.StatusPreconditionFailed
		}
		return "", 0
	}
	if im := r.Header.Get("If-Match"); im != "" {
		if !found || im != etag(existing.ChangeNumber) {
			return "etag mismatch", http.StatusPreconditionFailed
		}
	}
	return "", 0
}

// importCalendarBody converts a PUT body into the stored message its collection
// calls for: a VTODO in Tasks, a VJOURNAL in Journal, and a VEVENT elsewhere. On
// failure it also reports the HTTP status to answer with.
func (s *Server) importCalendarBody(st *objectstore.Store, fid int64, user string, body []byte) (*oxcmail.Message, int, error) {
	switch fid {
	case int64(mapi.PrivateFIDTasks):
		return importTaskBody(st, body)
	case int64(mapi.PrivateFIDJournal):
		msg, err := oxcical.ImportVJournal(body, icalOptions(st))
		if err != nil {
			return nil, http.StatusBadRequest, err
		}
		return msg, 0, nil
	}
	opt := icalOptions(st)
	var zones oxcical.ZoneLosses
	opt.OnUnresolvedZone = zones.Add
	// A client may PUT a floating time, which means its own wall clock; the
	// mailbox owner's zone is this server's reading of that.
	opt.DefaultZone = directory.UserZone(s.accounts, user)
	msg, err := oxcical.Import(body, opt)
	if err != nil {
		return nil, http.StatusBadRequest, err
	}
	s.logZoneLosses(&zones)
	return msg, 0, nil
}

// importTaskBody converts a Tasks PUT body into the shared task model and keeps
// the VTODO UID, the component's persistent identity (RFC 5545 3.8.4.7), in the
// same ICalUID named property events and journals use, so a GET answers with it.
func importTaskBody(st *objectstore.Store, body []byte) (*oxcmail.Message, int, error) {
	task, uid, ok := oxcical.ParseVTODO(body)
	if !ok {
		return nil, http.StatusBadRequest, errInvalidVTODO
	}
	props, err := oxtask.ToProps(task, st.GetNamedPropIDs)
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	if uid != "" {
		tag, err := allocStringTag(st, mapi.NameICalUID)
		if err != nil {
			return nil, http.StatusInternalServerError, err
		}
		props.Set(tag, uid)
	}
	return &oxcmail.Message{Props: props}, 0, nil
}

// taskUID is the UID a stored task is served under: the UID its VTODO carried,
// else the resource name, which is stable for the object.
func taskUID(st *objectstore.Store, msg *oxcmail.Message, name string) (string, error) {
	tag, ok, err := namedStringTag(st, mapi.NameICalUID, false)
	if err != nil || !ok {
		return name, err
	}
	v, has := msg.Props.Get(tag)
	if !has {
		return name, nil
	}
	if s, isStr := v.(string); isStr && s != "" {
		return s, nil
	}
	return name, nil
}

// taskManagedTags is the task model's managed set plus the stored UID, so a PUT
// whose body drops or changes the UID does not leave the previous one behind.
func taskManagedTags(st *objectstore.Store) ([]mapi.PropTag, error) {
	tags, err := oxtask.ManagedTags(st.GetNamedPropIDs)
	if err != nil {
		return nil, err
	}
	tag, ok, err := namedStringTag(st, mapi.NameICalUID, false)
	if err != nil {
		return nil, err
	}
	if ok {
		tags = append(tags, tag)
	}
	return tags, nil
}

// errInvalidVTODO is the body a Tasks PUT is refused with when its VTODO does not
// parse.
var errInvalidVTODO = errors.New("invalid VTODO")

// logZoneLosses records a calendar PUT whose times could not be bound to a zone.
// The write is accepted (the client's own reading of those times is unchanged),
// but each one is stored as if it were UTC, so the event can sit hours away from
// the hour its author picked. The zone id is recorded because it is the one fact
// needed to extend the zone table; no calendar content is.
func (s *Server) logZoneLosses(z *oxcical.ZoneLosses) {
	if z.Times() == 0 {
		return
	}
	s.Logger.Emit(logging.Event{
		Level:     logging.LevelWarn,
		Subsystem: logging.DAV,
		Name:      "calendar.zone_unresolved",
		Fields:    logging.Fields{"zones": z.ZoneIDs(), "times": z.Times()},
	})
}

// handleCalDelete removes a calendar object, honoring If-Match. Mirrors handleDelete.
func (s *Server) handleCalDelete(w http.ResponseWriter, r *http.Request, user, mailbox string) {
	st, fid, name, ok := s.openObjectCollection(w, r, mailbox, calTarget, false)
	if !ok {
		return
	}
	defer s.closeStore(st)

	obj, found, err := findObjectByName(st, fid, ".ics", name)
	if err != nil {
		s.davError(w, err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if failure, status := calDeletePrecondition(r, obj); failure != "" {
		http.Error(w, failure, status)
		return
	}
	// Capture the iCalendar before deleting so implicit scheduling can cancel the
	// meeting for its attendees (organizer delete) or decline it (attendee delete),
	// per RFC 6638 §3. Events only; the Tasks and Journal PIM folders never schedule.
	var oldBody string
	if eventsCollection(fid) {
		if ob, oerr := calendarData(st, obj.ID); oerr == nil {
			oldBody = ob
		}
	}
	// Route to the Recoverable Items dumpster (not a hard purge): the object leaves
	// the live view but its bumped change number is a sync-collection tombstone.
	if err := st.SoftDeleteObject(obj.ID); err != nil {
		s.davError(w, err, http.StatusInternalServerError)
		return
	}
	// Best-effort iTIP cancel/decline; a delivery failure never fails the delete. An
	// attendee delete with Schedule-Reply:F sends no reply (RFC 6638 8.1).
	if eventsCollection(fid) {
		s.scheduleOnChange(user, oldBody, "", scheduleReplyF(r))
	}
	w.WriteHeader(http.StatusNoContent)
}

// calDeletePrecondition evaluates the conditional headers a calendar DELETE may
// carry. If-Schedule-Tag-Match supersedes If-Match (RFC 6638 8.3). A non-empty
// message is the failure to report, at the given status.
func calDeletePrecondition(r *http.Request, obj objectstore.FolderObject) (string, int) {
	if ism := r.Header.Get("If-Schedule-Tag-Match"); ism != "" {
		if ism != scheduleTag(obj.ChangeNumber) {
			return "schedule-tag mismatch", http.StatusPreconditionFailed
		}
		return "", 0
	}
	if im := r.Header.Get("If-Match"); im != "" && im != etag(obj.ChangeNumber) {
		return "etag mismatch", http.StatusPreconditionFailed
	}
	return "", 0
}

// scheduleReplyF reports whether a request asks to suppress the scheduling reply via
// the Schedule-Reply: F header (RFC 6638 8.1); absent or T means send the reply.
func scheduleReplyF(r *http.Request) bool {
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("Schedule-Reply")), "F")
}

// omitStandardTimezones reports whether the client requested RFC 7809
// CalDAV-Timezones: F (omitting standard IANA VTIMEZONE blocks).
func omitStandardTimezones(r *http.Request) bool {
	if r == nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("CalDAV-Timezones")), "F")
}

// isSchedulingBody reports whether an iCalendar body is a scheduling object resource:
// a VEVENT carrying an ORGANIZER (RFC 6638 3.1).
func isSchedulingBody(body string) bool {
	return nodeOrganizer(firstVEvent(body)) != ""
}

// msgIsScheduling reports whether a stored calendar message is a scheduling object:
// it has attendees (recipients) or an organizer (sent-representing) identity.
func msgIsScheduling(msg *oxcmail.Message) bool {
	if len(msg.Recipients) > 0 {
		return true
	}
	return msg.Props.Has(mapi.PrSentRepresentingSmtpAddress)
}
