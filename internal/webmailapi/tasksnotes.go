package webmailapi

import (
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
	"hermex/internal/oxtask"
)

// taskJSON / noteJSON are the SPA's Task and Note shapes. A task maps to the
// canonical oxtask named properties (the one model ActiveSync, EWS, and a MAPI
// client share); a note maps to PR_SUBJECT (title) and PR_BODY (body).
type taskJSON struct {
	UID               string   `json:"uid"`
	Summary           string   `json:"summary"`
	Description       string   `json:"description,omitempty"`
	Start             string   `json:"start,omitempty"` // YYYY-MM-DD (task start date)
	Due               string   `json:"due,omitempty"`
	Status            int      `json:"status"`             // 0 not started, 1 in progress, 2 complete, 3 waiting, 4 deferred
	Percent           int      `json:"percent"`            // 0..100 (% complete)
	Priority          *int     `json:"priority,omitempty"` // 0=low, 1=normal, 2=high (PR_IMPORTANCE); absent when unset
	Reminder          bool     `json:"reminder,omitempty"` // PidLidReminderSet
	Categories        []string `json:"categories,omitempty"`
	Recurrence        string   `json:"recurrence,omitempty"`  // RRULE string (FREQ=DAILY/WEEKLY/MONTHLY/YEARLY;...)
	Owner             string   `json:"owner,omitempty"`       // PidLidTaskOwner (current keeper)
	Assigner          string   `json:"assigner,omitempty"`    // PidLidTaskAssigner (last assigner)
	AcceptState       int      `json:"acceptState,omitempty"` // PidLidTaskAcceptanceState: 0 not assigned/1 unknown/2 accepted/3 rejected
	Completed         bool     `json:"completed"`
	ETag              string   `json:"etag,omitempty"`
	ChangeKey         string   `json:"changeKey,omitempty"`
	ExpectedETag      string   `json:"expectedEtag,omitempty"`
	ExpectedChangeKey string   `json:"expectedChangeKey,omitempty"`
}

type noteJSON struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Body  string `json:"body"`
	Color int    `json:"color,omitempty"` // PidLidNoteColor: 0 blue, 1 green, 2 pink, 3 yellow, 4 white
	// LinkedMessageID annotates a mail: it holds that mail's
	// PR_INTERNET_MESSAGE_ID, so the note travels with the mail rather than with
	// the folder it happens to sit in. Empty on a free-standing note.
	LinkedMessageID string `json:"linkedMessageId,omitempty"`
}

// nameNoteLink is webmail's private named property holding the Message-ID of the
// mail a note annotates. The mail itself is never written to: an annotation must
// not change the message a mailbox may be sharing with someone else, and the
// Message-ID survives the mail being moved between folders, which its store id
// does not.
var nameNoteLink = mapi.PropertyName{Kind: mapi.MnidString, GUID: webmailNamespace, Name: "LinkedMessageID"}

// noteLinkTag resolves the note-link named property to a PtUnicode tag for this
// store, allocating its id when create is set (idempotent).
func noteLinkTag(st *objectstore.Store, create bool) (mapi.PropTag, error) {
	ids, err := st.GetNamedPropIDs(create, []mapi.PropertyName{nameNoteLink})
	if err != nil || len(ids) == 0 || ids[0] == 0 {
		return 0, err
	}
	return mapi.MakeTag(ids[0], mapi.PtUnicode), nil
}

// noteLinkOf reads the Message-ID a note annotates, or "" when it annotates none.
func noteLinkOf(st *objectstore.Store, msg *oxcmail.Message) string {
	tag, err := noteLinkTag(st, false)
	if err != nil || tag == 0 {
		return ""
	}
	return propString(msg, tag)
}

// fitsMAPILong reports whether a JSON integer fits the 32-bit MAPI long it is
// about to be stored in. JSON carries no width, so a value beyond int32 would
// otherwise wrap on assignment and land as a different, valid-looking setting.
func fitsMAPILong(v int) bool { return v >= math.MinInt32 && v <= math.MaxInt32 }

// propString returns a message property as a string (props may hold string or
// []byte for text values).
func propString(msg *oxcmail.Message, tag mapi.PropTag) string {
	v, ok := msg.Props.Get(tag)
	if !ok {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	case []byte:
		return string(t)
	default:
		return ""
	}
}

// jsonToTask / taskToJSON convert between the SPA's task shape and the canonical
// oxtask model. The SPA surfaces a subset (summary/description/due/completed); the
// other oxtask fields (reminder, importance, categories) set by ActiveSync or EWS on
// the same object are preserved on update by merging onto the stored task.
func jsonToTask(in taskJSON) oxtask.Task {
	t := oxtask.New()
	t.Subject = in.Summary
	t.Body = in.Description
	if in.Priority != nil {
		t.Importance = *in.Priority
	}
	t.ReminderSet = in.Reminder
	t.Categories = in.Categories
	t.RecurrenceRule = in.Recurrence
	t.Owner = in.Owner
	t.Assigner = in.Assigner
	if in.AcceptState > 0 {
		t.AcceptanceState = in.AcceptState
	}
	// Status takes precedence when >=0 (0 is a valid value: not started). When
	// set, Complete derives from it (status 2 = complete); otherwise the legacy
	// Completed boolean drives status/percent in ToProps.
	if in.Status >= 0 {
		t.Status = in.Status
		t.Complete = in.Status == 2
	} else {
		t.Complete = in.Completed
	}
	if in.Percent > 0 {
		t.PercentComplete = float64(in.Percent) / 100.0
	}
	if in.Due != "" {
		if due, ok := parseDue(in.Due); ok {
			t.Due = due
		}
	}
	if in.Start != "" {
		if start, ok := parseDue(in.Start); ok {
			t.Start = start
		}
	}
	return t
}

func taskToJSON(t oxtask.Task) taskJSON {
	j := taskJSON{
		Summary:     t.Subject,
		Description: t.Body,
		Reminder:    t.ReminderSet,
		Categories:  t.Categories,
		Recurrence:  t.RecurrenceRule,
		Owner:       t.Owner,
		Assigner:    t.Assigner,
	}
	// The model marks an unset importance and acceptance state with -1, which is
	// no value the SPA offers, so an unset field is left out and the SPA applies
	// its own default.
	if t.Importance >= 0 {
		priority := t.Importance
		j.Priority = &priority
	}
	if t.AcceptanceState > 0 {
		j.AcceptState = t.AcceptanceState
	}
	if t.Status >= 0 {
		j.Status = t.Status
		j.Completed = t.Status == 2
	} else {
		j.Completed = t.Complete
	}
	if t.PercentComplete >= 0 {
		j.Percent = int(t.PercentComplete*100 + 0.5)
	}
	if !t.Due.IsZero() {
		j.Due = formatDue(t.Due)
	}
	if !t.Start.IsZero() {
		j.Start = formatDue(t.Start)
	}
	return j
}

// parseDue accepts a date-only (YYYY-MM-DD) or an RFC3339 due string.
func parseDue(s string) (time.Time, bool) {
	if len(s) == 10 {
		if t, err := time.Parse("2006-01-02", s); err == nil {
			return t.UTC(), true
		}
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC(), true
	}
	return time.Time{}, false
}

// formatDue renders a due time as a date when it has no time-of-day, else RFC3339.
func formatDue(t time.Time) string {
	t = t.UTC()
	if t.Hour() == 0 && t.Minute() == 0 && t.Second() == 0 {
		return t.Format("2006-01-02")
	}
	return t.Format(time.RFC3339)
}

// storeJSONItem stores a JSON payload as a message (class + subject for display,
// body = the JSON), returning the new object id. Used for the contact distribution
// list, whose member array has no scalar property model.
func storeJSONItem(st *objectstore.Store, folderID int64, class, subject string, payload any) (int64, error) {
	b, err := json.Marshal(payload)
	if err != nil {
		return 0, err
	}
	var props mapi.PropertyValues
	props.Set(mapi.PrMessageClass, class)
	props.Set(mapi.PrSubject, subject)
	props.Set(mapi.PrBody, string(b))
	return st.CreateMessage(folderID, &oxcmail.Message{Props: props})
}

// storeTask writes a task as the canonical named properties, returning the new id.
func (s *Server) storeTask(st *objectstore.Store, t oxtask.Task) (int64, error) {
	props, err := oxtask.ToProps(t, st.GetNamedPropIDs)
	if err != nil {
		return 0, err
	}
	return st.CreateMessage(mapi.PrivateFIDTasks, &oxcmail.Message{Props: props})
}

// noteColorTag resolves PidLidNoteColor (NameNoteColor, PSETID_Note) to a PtLong
// tag for this store, allocating its id when create is set.
func noteColorTag(st *objectstore.Store, create bool) (mapi.PropTag, error) {
	ids, err := st.GetNamedPropIDs(create, []mapi.PropertyName{mapi.NameNoteColor})
	if err != nil || len(ids) == 0 || ids[0] == 0 {
		return 0, err
	}
	return mapi.PropTag(uint32(ids[0])<<16 | uint32(mapi.PtLong)), nil
}

// noteColorOf reads PidLidNoteColor from the stored note; an unset named prop
// yields 3 (yellow, the Outlook default).
func noteColorOf(st *objectstore.Store, msg *oxcmail.Message) int {
	tag, err := noteColorTag(st, false)
	if err != nil || tag == 0 {
		return 3
	}
	if v, ok := msg.Props.Get(tag); ok {
		if n, ok := v.(int32); ok {
			return int(n)
		}
	}
	return 3
}

// ---- Tasks ----

func (s *Server) handleGetTasks(w http.ResponseWriter, r *http.Request) {
	mb, ok := s.openPIMStore(w, r, mapi.PrivateFIDTasks, mapi.FrightsReadAny)
	if !ok {
		return
	}
	st := mb.st
	defer closeStore(st)
	objs, err := st.ListFolderObjects(mapi.PrivateFIDTasks)
	if err != nil {
		logError("list-tasks", err, logging.Fields{})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "tasks unavailable"})
		return
	}
	tasks := make([]taskJSON, 0, len(objs))
	for _, o := range objs {
		msg, err := st.OpenMessage(o.ID)
		if err != nil {
			logError("task-open", err, logging.Fields{"id": o.ID})
			continue
		}
		t, err := oxtask.FromProps(msg.Props, st.GetNamedPropIDs)
		if err != nil {
			// One task this server cannot read must not hide the others; it is
			// recorded and left out.
			logError("read-task", err, logging.Fields{"id": o.ID})
			continue
		}
		j := taskToJSON(t)
		j.UID = strconv.FormatInt(o.ID, 10)
		j.ETag, j.ChangeKey = itemETagFields(st, o.ID)
		tasks = append(tasks, j)
	}
	writeJSON(w, http.StatusOK, map[string]any{"tasks": tasks})
}

// validTaskInput reports whether a task's percent complete (0..100, MS-OXOTASK
// PidLidPercentComplete 0.0..1.0) and importance (0..2, PR_IMPORTANCE) are in
// range.
func validTaskInput(in taskJSON) bool {
	if in.Percent < 0 || in.Percent > 100 {
		return false
	}
	return in.Priority == nil || (*in.Priority >= 0 && *in.Priority <= 2)
}

func (s *Server) handleCreateTask(w http.ResponseWriter, r *http.Request) {
	// Status -1 means "not sent", so the legacy completed flag decides.
	in := taskJSON{Status: -1}
	if err := decodeJSON(r, &in); err != nil || !validTaskInput(in) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	mb, ok := s.openPIMStore(w, r, mapi.PrivateFIDTasks, mapi.FrightsCreate)
	if !ok {
		return
	}
	st := mb.st
	defer closeStore(st)
	if refuseOverQuota(w, st) {
		return
	}
	id, err := s.storeTask(st, jsonToTask(in))
	if err != nil {
		logError("task-create", err, logging.Fields{})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save task"})
		return
	}
	in.UID = strconv.FormatInt(id, 10)
	in.ExpectedETag, in.ExpectedChangeKey = "", ""
	in.ETag, in.ChangeKey = stampETagHeader(w, st, id)
	writeJSON(w, http.StatusOK, in)
}

func (s *Server) handleUpdateTask(w http.ResponseWriter, r *http.Request) {
	// Status -1 means "not sent", so the legacy completed flag decides.
	in := taskJSON{Status: -1}
	if err := decodeJSON(r, &in); err != nil || !validTaskInput(in) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	lock, ok := parseLockExpectation(r, in.ExpectedETag, in.ExpectedChangeKey)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid If-Match header"})
		return
	}
	in.ExpectedETag, in.ExpectedChangeKey = "", ""
	id, err := strconv.ParseInt(r.PathValue("uid"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	mb, ok := s.openPIMStore(w, r, mapi.PrivateFIDTasks, mapi.FrightsEditAny)
	if !ok {
		return
	}
	st := mb.st
	defer closeStore(st)
	if !objectInKind(w, st, id, inFolder(mapi.PrivateFIDTasks)) || !enforceLockIfRequired(w, st, lock) {
		return
	}
	merged, err := updateTaskInPlaceLocked(st, id, jsonToTask(in), lock, mb.user)
	if err != nil {
		writeTaskUpdateError(w, st, id, in, err)
		return
	}
	out := taskToJSON(merged)
	out.UID = strconv.FormatInt(id, 10)
	out.ETag, out.ChangeKey = stampETagHeader(w, st, id)
	writeJSON(w, http.StatusOK, out)
}

func writeTaskUpdateError(w http.ResponseWriter, st *objectstore.Store, id int64, in taskJSON, err error) {
	var vce *objectstore.VersionConflictError
	if errors.As(err, &vce) {
		cur, found := loadCurrentTaskJSON(st, id)
		var diffs []conflictFieldDiff
		if found {
			diffs = diffTaskFields(in, cur)
		}
		writeVersionConflict(w, st, id, vce.CurrentCN, cur, diffs)
		return
	}
	if errors.Is(err, errNoSuchTask) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "task not found"})
		return
	}
	logError("task-update", err, logging.Fields{})
	writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save task"})
}

func (s *Server) handleDeleteTask(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("uid"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad id"})
		return
	}
	lock, ok := parseLockExpectation(r, "", "")
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid If-Match header"})
		return
	}
	mb, ok := s.openPIMStore(w, r, mapi.PrivateFIDTasks, mapi.FrightsDeleteAny)
	if !ok {
		return
	}
	st := mb.st
	defer closeStore(st)
	if !objectInKind(w, st, id, inFolder(mapi.PrivateFIDTasks)) {
		return
	}
	cur, found := loadCurrentTaskJSON(st, id)
	var curAny any
	if found {
		curAny = cur
	}
	if !checkDeleteLock(w, st, id, lock, curAny) {
		return
	}
	if err := st.SoftDeleteObject(id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not delete task"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ---- Notes ----

func (s *Server) handleGetNotes(w http.ResponseWriter, r *http.Request) {
	st, ok := s.openStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	objs, err := st.ListFolderObjects(mapi.PrivateFIDNotes)
	if err != nil {
		logError("list-notes", err, logging.Fields{})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "notes unavailable"})
		return
	}
	notes := make([]noteJSON, 0, len(objs))
	for _, o := range objs {
		msg, err := st.OpenMessage(o.ID)
		if err != nil {
			logError("note-open", err, logging.Fields{"id": o.ID})
			continue
		}
		notes = append(notes, noteJSON{
			ID:              strconv.FormatInt(o.ID, 10),
			Title:           propString(msg, mapi.PrSubject),
			Body:            propString(msg, mapi.PrBody),
			Color:           noteColorOf(st, msg),
			LinkedMessageID: noteLinkOf(st, msg),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"notes": notes})
}

func (s *Server) handleCreateNote(w http.ResponseWriter, r *http.Request) {
	var in noteJSON
	if err := decodeJSON(r, &in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	st, ok := s.openStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	if refuseOverQuota(w, st) {
		return
	}
	var props mapi.PropertyValues
	props.Set(mapi.PrMessageClass, "IPM.StickyNote")
	props.Set(mapi.PrSubject, in.Title)
	props.Set(mapi.PrBody, in.Body)
	// Color 0 means unset; an absent PidLidNoteColor reads back as yellow (3),
	// the Outlook default. A non-zero color is stamped explicitly.
	setNoteColor(st, &props, in.Color)
	setNoteLink(st, &props, in.LinkedMessageID)
	id, err := st.CreateMessage(mapi.PrivateFIDNotes, &oxcmail.Message{Props: props})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save note"})
		return
	}
	in.ID = strconv.FormatInt(id, 10)
	if !noteColorSet(in.Color) {
		in.Color = 3
	}
	writeJSON(w, http.StatusOK, in)
}

func (s *Server) handleUpdateNote(w http.ResponseWriter, r *http.Request) {
	var in noteJSON
	if err := decodeJSON(r, &in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	st, ok := s.openStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || !isNote(st, id) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "note not found"})
		return
	}
	if !objectInKind(w, st, id, inFolder(mapi.PrivateFIDNotes)) {
		return
	}
	// The note is edited in place, so it keeps the id every other protocol holds
	// it by and every property the editor does not surface.
	var props mapi.PropertyValues
	props.Set(mapi.PrSubject, in.Title)
	props.Set(mapi.PrBody, in.Body)
	setNoteColor(st, &props, in.Color)
	setNoteLink(st, &props, in.LinkedMessageID)
	// The plain-text body replaces an HTML one another client wrote, or that stale
	// half would be what an HTML reader shows.
	if err := st.ModifyMessageProperties(id, props, mapi.PrHTML); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save note"})
		return
	}
	in.ID = strconv.FormatInt(id, 10)
	writeJSON(w, http.StatusOK, in)
}

// noteColorSet reports whether color names a PidLidNoteColor value
// (MS-OXONOTE: 0 blue .. 4 yellow). Zero means "unset" on this API, so only
// 1..4 are written; anything else is no colour a client can show.
func noteColorSet(color int) bool { return color >= 1 && color <= 4 }

// setNoteColor adds the note color to props when the editor sent a valid one;
// any other value leaves the stored color as it is.
func setNoteColor(st *objectstore.Store, props *mapi.PropertyValues, color int) {
	if !noteColorSet(color) {
		return
	}
	if tag, err := noteColorTag(st, true); err == nil && tag != 0 {
		// #nosec G115 -- noteColorSet above admits only 1..4
		props.Set(tag, int32(color))
	}
}

// isNote reports whether a stored object is a sticky note.
func isNote(st *objectstore.Store, id int64) bool {
	props, err := st.GetMessageProperties(id, mapi.PrMessageClass)
	return err == nil && strings.HasPrefix(strings.ToUpper(propStr(props, mapi.PrMessageClass)), "IPM.STICKYNOTE")
}

func (s *Server) handleDeleteNote(w http.ResponseWriter, r *http.Request) {
	s.deleteObjectByPath(w, r, "id", mapi.PrivateFIDNotes)
}

// deleteObjectByPath deletes an object-store item whose id is in the named path
// segment and which lives in folder fid.
func (s *Server) deleteObjectByPath(w http.ResponseWriter, r *http.Request, seg string, fid int64) {
	id, err := strconv.ParseInt(r.PathValue(seg), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad id"})
		return
	}
	mb, ok := s.openPIMStore(w, r, fid, mapi.FrightsDeleteAny)
	if !ok {
		return
	}
	st := mb.st
	defer closeStore(st)
	if !objectInKind(w, st, id, inFolder(fid)) {
		return
	}
	if err := st.SoftDeleteObject(id); err != nil {
		logError("delete-object", err, logging.Fields{"id": id, "folder": fid})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not delete"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// setNoteLink stamps the annotated mail's Message-ID onto a note's properties. An
// empty id leaves the property unset, which is a free-standing note.
func setNoteLink(st *objectstore.Store, props *mapi.PropertyValues, messageID string) {
	if messageID == "" {
		return
	}
	if tag, err := noteLinkTag(st, true); err == nil && tag != 0 {
		props.Set(tag, messageID)
	}
}

// handleGetMailNotes returns the notes annotating one mail. The mail is named by
// the SPA's opaque message id and its Message-ID is read server-side, so the
// browser never has to know or send it, and a mail that carries none (a draft, an
// item this server composed) simply has no notes.
func (s *Server) handleGetMailNotes(w http.ResponseWriter, r *http.Request) {
	mb, fid, uid, ok := s.locateMailbox(w, r, r.URL.Query().Get("id"), accessRead)
	if !ok {
		return
	}
	defer closeStore(mb.st)
	st := mb.st
	// The notes live in the Notes folder of the same mailbox, which a shared
	// mailbox gates on its own.
	if !mb.readAllowed(mapi.PrivateFIDNotes) {
		writeJSON(w, http.StatusOK, map[string]any{"notes": []noteJSON{}})
		return
	}
	info, err := st.MessageByUID(fid, uid)
	if err != nil {
		answerMailNotesFailure(w, err)
		return
	}
	msg, err := st.OpenMessage(info.ID)
	if err != nil {
		answerMailNotesFailure(w, err)
		return
	}
	notes := make([]noteJSON, 0)
	if link := propString(msg, mapi.PrInternetMessageID); link != "" {
		notes, err = notesLinkedTo(st, link)
		if err != nil {
			logError("list-linked-notes", err, logging.Fields{})
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "notes unavailable"})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"notes": notes})
}

// answerMailNotesFailure answers a mail lookup that failed: a mail that is not
// there is 404, any other failure is a recorded 500, so a damaged store is never
// reported as a missing mail.
func answerMailNotesFailure(w http.ResponseWriter, err error) {
	if errors.Is(err, objectstore.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	logError("mail-notes-open", err, logging.Fields{})
	writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "notes unavailable"})
}

// notesLinkedTo collects the mailbox's notes annotating the given Message-ID. A
// store that has never stored such a note resolves no tag and matches nothing.
//
// A tag or folder read that fails is an error, so a store failure is never
// shown as "no notes on this message".
func notesLinkedTo(st *objectstore.Store, messageID string) ([]noteJSON, error) {
	out := make([]noteJSON, 0)
	tag, err := noteLinkTag(st, false)
	if err != nil {
		return nil, err
	}
	if tag == 0 {
		return out, nil
	}
	objs, err := st.ListFolderObjects(mapi.PrivateFIDNotes)
	if err != nil {
		return nil, err
	}
	for _, o := range objs {
		msg, err := st.OpenMessage(o.ID)
		if err != nil {
			logError("note-open", err, logging.Fields{"id": o.ID})
			continue
		}
		if propString(msg, tag) != messageID {
			continue
		}
		out = append(out, noteJSON{
			ID:              strconv.FormatInt(o.ID, 10),
			Title:           propString(msg, mapi.PrSubject),
			Body:            propString(msg, mapi.PrBody),
			Color:           noteColorOf(st, msg),
			LinkedMessageID: messageID,
		})
	}
	return out, nil
}

// mailLinkFor reads the Message-ID of one mail server-side. A non-zero status is
// the failure to report, with the reason to send back; the browser never handles
// the Message-ID and so cannot link a note to a mail it cannot open.
func mailLinkFor(st *objectstore.Store, fid int64, uid uint32) mailLink {
	info, err := st.MessageByUID(fid, uid)
	if err != nil {
		return mailLink{status: http.StatusNotFound, reason: "not found"}
	}
	msg, err := st.OpenMessage(info.ID)
	if err != nil {
		return mailLink{status: http.StatusNotFound, reason: "not found"}
	}
	link := propString(msg, mapi.PrInternetMessageID)
	if link == "" {
		// A draft or an item this server composed, not received mail.
		return mailLink{status: http.StatusBadRequest, reason: "this message cannot be annotated"}
	}
	return mailLink{link: link}
}

// mailLink is what mailLinkFor resolves: the Message-ID a note links to, or the
// status and reason to answer when the mail cannot be annotated (status 0 when
// it can).
type mailLink struct {
	link   string
	status int
	reason string
}

// noteProps builds the sticky note that carries the link back to the mail.
func noteProps(st *objectstore.Store, title, body string, color int, link string) mapi.PropertyValues {
	var props mapi.PropertyValues
	props.Set(mapi.PrMessageClass, "IPM.StickyNote")
	props.Set(mapi.PrSubject, title)
	props.Set(mapi.PrBody, body)
	setNoteColor(st, &props, color)
	setNoteLink(st, &props, link)
	return props
}

// handleCreateMailNote annotates one mail. The mail is named by the SPA's opaque
// message id and its Message-ID is read server-side, the same way
// handleGetMailNotes reads it, so the browser never handles it and cannot link a
// note to a mail it cannot open. A mail carrying no Message-ID cannot be
// annotated; that is a draft or an item this server composed, not received mail.
func (s *Server) handleCreateMailNote(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID    string `json:"id"`
		Title string `json:"title"`
		Body  string `json:"body"`
		Color int    `json:"color,omitempty"`
	}
	if err := decodeJSON(r, &in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	mb, fid, uid, ok := s.locateMailbox(w, r, in.ID, accessRead)
	if !ok {
		return
	}
	defer closeStore(mb.st)
	st := mb.st
	if !mb.writeAllowed(mapi.PrivateFIDNotes) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	ml := mailLinkFor(st, fid, uid)
	if ml.status != 0 {
		writeJSON(w, ml.status, map[string]string{"error": ml.reason})
		return
	}
	if refuseOverQuota(w, st) {
		return
	}

	props := noteProps(st, in.Title, in.Body, in.Color, ml.link)
	id, err := st.CreateMessage(mapi.PrivateFIDNotes, &oxcmail.Message{Props: props})
	if err != nil {
		logError("create-mail-note", err, logging.Fields{})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save note"})
		return
	}
	writeJSON(w, http.StatusOK, noteJSON{
		ID: strconv.FormatInt(id, 10), Title: in.Title, Body: in.Body,
		Color: in.Color, LinkedMessageID: ml.link,
	})
}
