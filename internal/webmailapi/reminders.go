package webmailapi

import (
	"net/http"
	"strconv"
	"time"

	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
	"hermex/internal/oxtask"
)

// reminderJSON is one due reminder the SPA's ReminderDialog lists. The id is the
// object-store message id; type tells the dialog whether the reminder is for an
// appointment or a task so it can open the right editor. dueTime is when the
// reminder fires (PidLidReminderTime), start is the appointment/task start.
type reminderJSON struct {
	ID      string `json:"id"`
	Subject string `json:"subject"`
	Type    string `json:"type"`            // "appointment" or "task"
	DueTime string `json:"dueTime"`         // RFC3339, when the reminder fires
	Start   string `json:"start,omitempty"` // the appointment/task start
}

// handleGetReminders lists the due reminders across the calendar and Tasks folders:
// every appointment or task with PidLidReminderSet=true whose PidLidReminderTime has
// passed (the MS-OXOCAL "FlagDueBy <= now" rule, simplified to non-recurring for v1).
// Mirrors the reference reminderlistmodule's enumerate-then-filter, capped at 99.
func (s *Server) handleGetReminders(w http.ResponseWriter, r *http.Request) {
	st, ok := s.openStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	now := time.Now().UTC()
	appts, err := listReminders(st, mapi.PrivateFIDCalendar, "appointment", now)
	if err != nil {
		logError("list-reminders", err, logging.Fields{"folder": "calendar"})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "reminders unavailable"})
		return
	}
	tasks, err := listReminders(st, mapi.PrivateFIDTasks, "task", now)
	if err != nil {
		logError("list-reminders", err, logging.Fields{"folder": "tasks"})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "reminders unavailable"})
		return
	}
	mails := listMailReminders(st, now)
	all := append(appts, tasks...)
	all = append(all, mails...)
	if len(all) > 99 {
		all = all[:99]
	}
	writeJSON(w, http.StatusOK, map[string]any{"reminders": all})
}

func listMailReminders(st *objectstore.Store, now time.Time) []reminderJSON {
	ids, err := st.GetNamedPropIDs(false, []mapi.PropertyName{mapi.NameReminderSet, mapi.NameReminderTime, mapi.NameReminderSignalTime})
	if err != nil || len(ids) < 3 {
		return nil
	}
	setTag := mapi.MakeTag(ids[0], mapi.PtBoolean)
	timeTag := mapi.MakeTag(ids[1], mapi.PtSysTime)
	sigTag := mapi.MakeTag(ids[2], mapi.PtSysTime)
	folders, err := st.ListFolders()
	if err != nil {
		return nil
	}
	var out []reminderJSON
	for i := range folders {
		fid := folders[i].ID
		if fid == mapi.PrivateFIDCalendar || fid == mapi.PrivateFIDTasks || !inReminderFolder(st, fid) {
			continue
		}
		out = appendMailFolderReminderRows(st, fid, setTag, timeTag, sigTag, now, out)
		if len(out) >= 99 {
			return out[:99]
		}
	}
	return out
}

func appendMailFolderReminderRows(st *objectstore.Store, fid int64, setTag, timeTag, sigTag mapi.PropTag, now time.Time, out []reminderJSON) []reminderJSON {
	msgs, err := st.ListMessages(fid)
	if err != nil {
		return out
	}
	for i := range msgs {
		due, subject, ok := mailMessageReminder(st, msgs[i].ID, setTag, timeTag, sigTag)
		if !ok || due.After(now) {
			continue
		}
		ts := due.UTC().Format(time.RFC3339)
		out = append(out, reminderJSON{
			ID:      strconv.FormatInt(msgs[i].ID, 10),
			Subject: subject,
			Type:    "mail",
			DueTime: ts,
			Start:   ts,
		})
		if len(out) >= 99 {
			break
		}
	}
	return out
}

func mailMessageReminder(st *objectstore.Store, msgID int64, setTag, timeTag, sigTag mapi.PropTag) (time.Time, string, bool) {
	props, err := st.GetMessageProperties(msgID, mapi.PrSubject, mapi.PrFlagStatus, setTag, timeTag, sigTag)
	if err != nil {
		return time.Time{}, "", false
	}
	rawSet, hasSet := props.Get(setTag)
	remSet := asBool(rawSet)
	if hasSet && !remSet {
		return time.Time{}, "", false
	}
	flagRaw, flagHas := props.Get(mapi.PrFlagStatus)
	flagVal, flagOK := flagRaw.(int32)
	flagged := flagHas && flagOK && flagVal == objectstore.FlagStatusFlagged
	if !remSet && !flagged {
		return time.Time{}, "", false
	}
	due := timeProp(props, sigTag)
	if due.IsZero() {
		due = timeProp(props, timeTag)
	}
	if due.IsZero() {
		return time.Time{}, "", false
	}
	return due, strProp(props, mapi.PrSubject), true
}

// listReminders enumerates one folder's objects and returns those with a fired
// reminder. Appointment reminders read PidLidReminderSet/Time from the named props
// oxcical stores; task reminders reuse oxtask.FromProps.
//
// A folder that cannot be listed is an error, so a store failure is never shown
// as "no reminders due".
func listReminders(st *objectstore.Store, folderID int64, kind string, now time.Time) ([]reminderJSON, error) {
	objs, err := st.ListFolderObjects(folderID)
	if err != nil {
		return nil, err
	}
	out := make([]reminderJSON, 0, len(objs))
	for _, o := range objs {
		msg, err := st.OpenMessage(o.ID)
		if err != nil {
			continue
		}
		var due time.Time
		var subject, startStr string
		if kind == "appointment" {
			due, subject, startStr = appointmentReminder(st, msg)
		} else {
			due, subject, startStr = taskReminder(st, msg)
		}
		if due.IsZero() || due.After(now) {
			continue
		}
		out = append(out, reminderJSON{
			ID:      strconv.FormatInt(o.ID, 10),
			Subject: subject,
			Type:    kind,
			DueTime: due.UTC().Format(time.RFC3339),
			Start:   startStr,
		})
		if len(out) >= 99 {
			break
		}
	}
	return out, nil
}

// appointmentReminder reads a calendar item's reminder; a zero time means no due
// reminder. The fire instant is PidLidReminderTime when set, else the appointment
// start minus PidLidReminderDelta (the VALARM lead time oxcical stores), the same
// FlagDueBy fallback the reference reminderlistmodule applies.
func appointmentReminder(st *objectstore.Store, msg *oxcmail.Message) (due time.Time, subject, start string) {
	ids, err := st.GetNamedPropIDs(false, []mapi.PropertyName{mapi.NameReminderSet, mapi.NameReminderTime, mapi.NameReminderDelta, mapi.NameAppointmentStartWhole, mapi.NameReminderSignalTime})
	if err != nil || len(ids) < 5 {
		return
	}
	setTag := mapi.MakeTag(ids[0], mapi.PtBoolean)
	timeTag := mapi.MakeTag(ids[1], mapi.PtSysTime)
	deltaTag := mapi.MakeTag(ids[2], mapi.PtLong)
	startTag := mapi.MakeTag(ids[3], mapi.PtSysTime)
	sigTag := mapi.MakeTag(ids[4], mapi.PtSysTime)
	if b, ok := msg.Props.Get(setTag); !ok || !asBool(b) {
		return
	}
	due = timeProp(msg.Props, sigTag)
	if due.IsZero() {
		due = timeProp(msg.Props, timeTag)
	}
	startT := timeProp(msg.Props, startTag)
	if due.IsZero() && !startT.IsZero() {
		due = startT.Add(-reminderDelta(msg.Props, deltaTag))
	}
	subject = strProp(msg.Props, mapi.PrSubject)
	if !startT.IsZero() {
		start = startT.UTC().Format(time.RFC3339)
	}
	return
}

// reminderDelta is the VALARM lead time oxcical stores, falling back to
// Outlook's 15-minute calendar default when it is unset or not positive.
func reminderDelta(props mapi.PropertyValues, deltaTag mapi.PropTag) time.Duration {
	v, ok := props.Get(deltaTag)
	if !ok {
		return 15 * time.Minute
	}
	n, ok := v.(int32)
	if !ok || n <= 0 {
		return 15 * time.Minute
	}
	return time.Duration(n) * time.Minute
}

// taskReminder reads a task's reminder through the oxtask model. The fire instant is
// PidLidReminderTime when set, else the task Due (Outlook's task reminder defaults to
// the due time).
func taskReminder(st *objectstore.Store, msg *oxcmail.Message) (due time.Time, subject, start string) {
	t, err := oxtask.FromProps(msg.Props, st.GetNamedPropIDs)
	if err != nil || !t.ReminderSet {
		return
	}
	if ids, nErr := st.GetNamedPropIDs(false, []mapi.PropertyName{mapi.NameReminderSignalTime}); nErr == nil && len(ids) == 1 && ids[0] != 0 {
		due = timeProp(msg.Props, mapi.MakeTag(ids[0], mapi.PtSysTime))
	}
	if due.IsZero() {
		due = t.ReminderTime
	}
	if due.IsZero() {
		due = t.Due
	}
	subject = t.Subject
	if !t.Start.IsZero() {
		start = t.Start.UTC().Format(time.RFC3339)
	}
	return
}

// asBool unwraps a MAPI boolean (stored as Go bool).
func asBool(v any) bool {
	b, _ := v.(bool)
	return b
}

// timeProp reads a PidLidReminderTime-style PtSysTime from a property bag.
func timeProp(p mapi.PropertyValues, tag mapi.PropTag) time.Time {
	if tag == 0 {
		return time.Time{}
	}
	v, ok := p.Get(tag)
	if !ok {
		return time.Time{}
	}
	nt, ok := v.(uint64)
	if !ok {
		return time.Time{}
	}
	return mapi.NTTimeToUnix(nt).UTC()
}

// strProp reads a string property (string or []byte) from a property bag.
func strProp(p mapi.PropertyValues, tag mapi.PropTag) string {
	v, ok := p.Get(tag)
	if !ok {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	case []byte:
		return string(t)
	}
	return ""
}

// handleDismissReminder clears a reminder: PidLidReminderSet=false on the message.
// Recurring-series next-instance advancement is a follow-on (v1 dismisses the whole
// reminder, matching the non-recurring path of the reference dismissItem).
func (s *Server) handleDismissReminder(w http.ResponseWriter, r *http.Request) {
	s.mutateReminder(w, r, func(due time.Time) (mapi.PropertyValues, []mapi.PropTag) {
		var p mapi.PropertyValues
		p.Set(mapi.MakeTag(0, mapi.PtBoolean), false) // tag filled by caller
		return p, nil
	}, false)
}

const maxSnoozeMinutes = 365 * 24 * 60

// handleSnoozeReminder postpones a reminder by the requested minutes: PidLidReminderTime
// advances to now+minutes while PidLidReminderSet stays true.
func (s *Server) handleSnoozeReminder(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Minutes int `json:"minutes"`
	}
	// A year bounds the snooze: minutes beyond it overflow time.Duration and
	// wrap the reminder into the past.
	if err := decodeJSON(r, &req); err != nil || req.Minutes <= 0 || req.Minutes > maxSnoozeMinutes {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "minutes required"})
		return
	}
	delta := time.Duration(req.Minutes) * time.Minute
	s.mutateReminder(w, r, func(due time.Time) (mapi.PropertyValues, []mapi.PropTag) {
		base := time.Now().UTC()
		if due.After(base) {
			base = due
		}
		var p mapi.PropertyValues
		p.Set(mapi.MakeTag(0, mapi.PtSysTime), mapi.UnixToNTTime(base.Add(delta)))
		return p, nil
	}, true)
}

// mutateReminder resolves the message's reminder named props, applies the builder to
// produce the new props (dismissing clears the flag, snoozing advances the time), and
// writes them back. keepSet true leaves ReminderSet as-is (snooze); false sets it false
// (dismiss). The builder receives a zero MakeTag placeholder; the real tags are
// substituted here from the store's resolver.
func (s *Server) mutateReminder(w http.ResponseWriter, r *http.Request, build func(due time.Time) (mapi.PropertyValues, []mapi.PropTag), keepSet bool) {
	st, ok := s.openStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad id"})
		return
	}
	if !objectInKind(w, st, id, inReminderFolder) {
		return
	}
	msg, err := st.OpenMessage(id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "reminder not found"})
		return
	}
	setTag, timeTag, sigTag, ok := reminderTags(st)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not resolve reminder props"})
		return
	}
	if !isReminderTarget(st, id, msg.Props, setTag) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	curDue := timeProp(msg.Props, sigTag)
	if curDue.IsZero() {
		curDue = timeProp(msg.Props, timeTag)
	}
	props, deletes := build(curDue)
	out := substituteReminderTags(props, setTag, timeTag, sigTag)
	if !keepSet {
		out.Set(setTag, false)
	} else {
		out.Set(setTag, true)
	}
	if err := st.ModifyMessageProperties(id, out, deletes...); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save reminder"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func isReminderTarget(st *objectstore.Store, id int64, props mapi.PropertyValues, setTag mapi.PropTag) bool {
	fid, err := st.MessageFolder(id)
	if err != nil {
		return false
	}
	if inCalendar(st, fid) || fid == int64(mapi.PrivateFIDTasks) {
		return true
	}
	v, ok := props.Get(setTag)
	flag, isBool := v.(bool)
	return ok && isBool && flag
}

func reminderTags(st *objectstore.Store) (setTag, timeTag, sigTag mapi.PropTag, ok bool) {
	ids, err := st.GetNamedPropIDs(true, []mapi.PropertyName{mapi.NameReminderSet, mapi.NameReminderTime, mapi.NameReminderSignalTime})
	if err != nil || len(ids) < 3 || ids[0] == 0 || ids[1] == 0 || ids[2] == 0 {
		return 0, 0, 0, false
	}
	return mapi.MakeTag(ids[0], mapi.PtBoolean), mapi.MakeTag(ids[1], mapi.PtSysTime), mapi.MakeTag(ids[2], mapi.PtSysTime), true
}

func substituteReminderTags(props mapi.PropertyValues, setTag, timeTag, sigTag mapi.PropTag) mapi.PropertyValues {
	var out mapi.PropertyValues
	for i := range props {
		tp := props[i]
		switch tp.Tag.Type() {
		case mapi.PtBoolean:
			out.Set(setTag, tp.Value)
		case mapi.PtSysTime:
			out.Set(timeTag, tp.Value)
			out.Set(sigTag, tp.Value)
		default:
			out.Set(tp.Tag, tp.Value)
		}
	}
	return out
}
