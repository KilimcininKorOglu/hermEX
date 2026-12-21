// Package oxtask is the protocol-independent task model. Every surface that exposes
// tasks (webmail, ActiveSync, EWS, CalDAV) converts to and from the one Task shape
// here, mapped onto the MS-OXOTASK named properties, so a single task object is
// identical across every protocol and to a MAPI client (Outlook).
package oxtask

import (
	"time"

	"hermex/internal/mapi"
	"hermex/internal/recurrence"
)

// The highest value each enumerated property defines: PidTagImportance and
// PidTagSensitivity ([MS-OXCMSG] 2.2.1.11, 2.2.1.13), PidLidTaskStatus and
// PidLidTaskAcceptanceState ([MS-OXOTASK] 2.2.2.2.2, 2.2.2.2.10). Each starts at 0.
const (
	maxImportance      = 2
	maxSensitivity     = 3
	maxStatus          = 4
	maxAcceptanceState = 3
	maxCalendarType    = 23
	maxFirstDayOfWeek  = 6
)

// defined reports whether a model integer is one of the values 0..highest its
// property defines. The model's ints come from protocol mappers fed by client
// input (a JSON body, a WBXML element, a SOAP element), none of which is bound by
// the property, so a value outside the range would be stored for every client to
// read as a level that does not exist. Every value it admits fits a 32-bit long.
func defined(v, highest int) bool { return v >= 0 && v <= highest }

// MessageClass is the store message class for a task object.
const MessageClass = "IPM.Task"

// Resolver maps named properties to store property ids (a store's GetNamedPropIDs).
type Resolver func(create bool, names []mapi.PropertyName) ([]uint16, error)

// Task is the logical task. Zero-value times mean unset; Importance and Sensitivity
// are -1 when unset (PR_IMPORTANCE / PR_SENSITIVITY are 0..2 otherwise). Status is
// -1 when unset (0=not started, 1=in progress, 2=complete, 3=waiting, 4=deferred);
// PercentComplete is -1 when unset (0.0..1.0 otherwise). When Status/Percent are
// unset, ToProps derives them from Complete for backward compatibility.
type Task struct {
	Subject         string
	Body            string
	Start           time.Time
	Due             time.Time
	Complete        bool
	DateCompleted   time.Time
	Status          int // -1 unset, else 0..4 (PidLidTaskStatus)
	PercentComplete float64
	ReminderSet     bool
	ReminderTime    time.Time
	Importance      int
	Sensitivity     int
	Categories      []string
	RecurrenceRule  string    // RRULE string (webmail-only recurrence; see mapi.NameTaskRecurrenceRule)
	RecurStart      time.Time // MS-ASTASK Recurrence>Start (first occurrence instant)
	Regenerate      bool      // MS-ASTASK Recurrence>Regenerate
	DeadOccur       bool      // MS-ASTASK Recurrence>DeadOccur (PidLidTaskDeadOccurrence)
	CalendarType    int       // MS-ASTASK Recurrence>CalendarType: -1 unset, else 0..23
	IsLeapMonth     bool      // MS-ASTASK Recurrence>IsLeapMonth
	FirstDayOfWeek  int       // MS-ASTASK Recurrence>FirstDayOfWeek: -1 unset, else 0..6 (Sunday..Saturday)
	OrdinalDate     time.Time // MS-ASTASK OrdinalDate
	SubOrdinalDate  string    // MS-ASTASK SubOrdinalDate
	Owner           string    // PidLidTaskOwner (current keeper), "" when unassigned
	Assigner        string    // PidLidTaskAssigner (last assigner), "" on the assigner's own copy
	AcceptanceState int       // PidLidTaskAcceptanceState: -1 unset, 0 not assigned, 1 unknown, 2 accepted, 3 rejected
	FCreator        bool      // PidLidTaskFCreator: this copy belongs to the original creator
	LastUpdate      time.Time // PidLidTaskLastUpdate (assignment-related change time)
}

// taskNames lists the named properties a task resolves, in a fixed order indexed by
// the idx* constants below.
var taskNames = []mapi.PropertyName{
	mapi.NameTaskStatus,          // PtLong
	mapi.NamePercentComplete,     // PtDouble
	mapi.NameTaskStartDate,       // PtSysTime
	mapi.NameTaskDueDate,         // PtSysTime
	mapi.NameTaskDateCompleted,   // PtSysTime
	mapi.NameTaskComplete,        // PtBoolean
	mapi.NameCommonStart,         // PtSysTime
	mapi.NameCommonEnd,           // PtSysTime
	mapi.NameReminderTime,        // PtSysTime
	mapi.NameReminderSet,         // PtBoolean
	mapi.NameKeywords,            // PtMvUnicode
	mapi.NameTaskRecurrenceRule,  // PtUnicode (RRULE string; webmail-only, see mapi.NameTaskRecurrenceRule)
	mapi.NameTaskOwner,           // PtUnicode
	mapi.NameTaskAssigner,        // PtUnicode
	mapi.NameTaskAcceptanceState, // PtLong
	mapi.NameTaskFCreator,        // PtBoolean
	mapi.NameTaskLastUpdate,      // PtSysTime
	mapi.NameTaskRecurrence,      // PtBinary (MS-OXOCAL RecurrencePattern blob)
	mapi.NameTaskDeadOccurrence,  // PtBoolean
	mapi.NameTaskFRecurring,      // PtBoolean
	mapi.NameTaskRecurStart,      // PtSysTime
	mapi.NameTaskRegenerate,      // PtBoolean
	mapi.NameTaskCalendarType,    // PtLong
	mapi.NameTaskIsLeapMonth,     // PtBoolean
	mapi.NameTaskFirstDayOfWeek,  // PtLong
	mapi.NameTaskOrdinalDate,     // PtSysTime
	mapi.NameTaskSubOrdinalDate,  // PtUnicode
}

const (
	idxStatus = iota
	idxPercent
	idxStartDate
	idxDueDate
	idxDateCompleted
	idxComplete
	idxCommonStart
	idxCommonEnd
	idxReminderTime
	idxReminderSet
	idxKeywords
	idxRecurrenceRule
	idxOwner
	idxAssigner
	idxAcceptanceState
	idxFCreator
	idxLastUpdate
	idxTaskRecurrence
	idxDeadOccurrence
	idxFRecurring
	idxRecurStart
	idxRegenerate
	idxCalendarType
	idxIsLeapMonth
	idxFirstDayOfWeek
	idxOrdinalDate
	idxSubOrdinalDate
)

// New returns a Task with the unset sentinels (Importance/Sensitivity/Status = -1,
// PercentComplete = -1, AcceptanceState = -1, CalendarType = -1, FirstDayOfWeek = -1).
func New() Task {
	return Task{
		Importance:      -1,
		Sensitivity:     -1,
		Status:          -1,
		PercentComplete: -1,
		AcceptanceState: -1,
		CalendarType:    -1,
		FirstDayOfWeek:  -1,
	}
}

// ToProps renders a task to MAPI properties, allocating the named-property ids.
func ToProps(t Task, resolve Resolver) (mapi.PropertyValues, error) {
	ids, err := resolve(true, taskNames)
	if err != nil {
		return nil, err
	}
	var p mapi.PropertyValues
	w := taskWriter{p: &p, ids: ids}
	w.writeCore(t)
	w.writeSchedule(t)
	w.writeProgress(t)
	w.writeReminder(t)
	w.writeCategories(t)
	w.writeRecurrence(t)
	w.writeAssignment(t)
	return p, nil
}

// taskWriter accumulates a task's properties. Every named-property write is skipped
// when the store allocated no id for that name.
type taskWriter struct {
	p   *mapi.PropertyValues
	ids []uint16
}

// time writes a named PtSysTime property, skipping an unset instant.
func (w taskWriter) time(idx int, when time.Time) {
	if w.ids[idx] != 0 && !when.IsZero() {
		w.p.Set(mapi.MakeTag(w.ids[idx], mapi.PtSysTime), mapi.UnixToNTTime(when))
	}
}

// boolean writes a named PtBoolean property.
func (w taskWriter) boolean(idx int, v bool) {
	if w.ids[idx] != 0 {
		w.p.Set(mapi.MakeTag(w.ids[idx], mapi.PtBoolean), v)
	}
}

// long writes a named PtLong property.
func (w taskWriter) long(idx int, v int32) {
	if w.ids[idx] != 0 {
		w.p.Set(mapi.MakeTag(w.ids[idx], mapi.PtLong), v)
	}
}

// double writes a named PtDouble property.
func (w taskWriter) double(idx int, v float64) {
	if w.ids[idx] != 0 {
		w.p.Set(mapi.MakeTag(w.ids[idx], mapi.PtDouble), v)
	}
}

// text writes a named PtUnicode property, skipping an empty value.
func (w taskWriter) text(idx int, s string) {
	if s != "" && w.ids[idx] != 0 {
		w.p.Set(mapi.MakeTag(w.ids[idx], mapi.PtUnicode), s)
	}
}

// writeCore writes the message class, the subject/body and the two handling levels.
func (w taskWriter) writeCore(t Task) {
	w.p.Set(mapi.PrMessageClass, MessageClass)
	w.p.Set(mapi.PrSubject, t.Subject)
	w.p.Set(mapi.PrBody, t.Body)
	if defined(t.Importance, maxImportance) {
		// #nosec G115 -- the guard on the line above admits only 0..2
		w.p.Set(mapi.PrImportance, int32(t.Importance))
	}
	if defined(t.Sensitivity, maxSensitivity) {
		// #nosec G115 -- the guard on the line above admits only 0..3
		w.p.Set(mapi.PrSensitivity, int32(t.Sensitivity))
	}
}

// writeSchedule writes the start and due instants to both the task-specific and the
// common date properties.
func (w taskWriter) writeSchedule(t Task) {
	w.time(idxStartDate, t.Start)
	w.time(idxCommonStart, t.Start)
	w.time(idxDueDate, t.Due)
	w.time(idxCommonEnd, t.Due)
}

// writeProgress writes the completion flag, the status, the percentage and the
// completion date.
func (w taskWriter) writeProgress(t Task) {
	w.boolean(idxComplete, t.Complete)
	w.long(idxStatus, taskStatus(t))
	w.double(idxPercent, taskPercent(t))
	if t.Complete {
		w.time(idxDateCompleted, t.DateCompleted)
	}
}

// taskStatus is the status to store: the model's own value when set, otherwise
// derived from Complete.
func taskStatus(t Task) int32 {
	if defined(t.Status, maxStatus) {
		// #nosec G115 -- the guard on the line above admits only 0..4
		return int32(t.Status)
	}
	if t.Complete {
		return 2 // olComplete
	}
	return 0
}

// taskPercent is the percentage to store: the model's own value when set, otherwise
// derived from Complete.
func taskPercent(t Task) float64 {
	if t.PercentComplete >= 0 && t.PercentComplete <= 1 {
		return t.PercentComplete
	}
	if t.Complete {
		return 1.0
	}
	return 0
}

// writeReminder writes the reminder flag, plus the instant when one is set.
func (w taskWriter) writeReminder(t Task) {
	w.boolean(idxReminderSet, t.ReminderSet)
	if t.ReminderSet {
		w.time(idxReminderTime, t.ReminderTime)
	}
}

// writeCategories writes the keyword list when the task carries one.
func (w taskWriter) writeCategories(t Task) {
	if len(t.Categories) > 0 && w.ids[idxKeywords] != 0 {
		w.p.Set(mapi.MakeTag(w.ids[idxKeywords], mapi.PtMvUnicode), t.Categories)
	}
}

// writeRecurrence writes the RRULE text and the MS-OXOCAL RecurrencePattern blob
// Outlook reads for a recurring task. The series anchor is the task start (falling
// back to the due date so a due-only recurring task still emits a valid blob); a blob
// is emitted only when the anchor is set.
func (w taskWriter) writeRecurrence(t Task) {
	w.time(idxOrdinalDate, t.OrdinalDate)
	w.text(idxSubOrdinalDate, t.SubOrdinalDate)
	w.boolean(idxFRecurring, t.RecurrenceRule != "")
	if t.RecurrenceRule == "" {
		return
	}
	w.text(idxRecurrenceRule, t.RecurrenceRule)
	w.time(idxRecurStart, t.RecurStart)
	if t.Regenerate {
		w.boolean(idxRegenerate, true)
	}
	if t.DeadOccur {
		w.boolean(idxDeadOccurrence, true)
	}
	if defined(t.CalendarType, maxCalendarType) {
		// #nosec G115 -- guarded above to 0..23
		w.long(idxCalendarType, int32(t.CalendarType))
	}
	if t.IsLeapMonth {
		w.boolean(idxIsLeapMonth, true)
	}
	if defined(t.FirstDayOfWeek, maxFirstDayOfWeek) {
		// #nosec G115 -- guarded above to 0..6
		w.long(idxFirstDayOfWeek, int32(t.FirstDayOfWeek))
	}
	w.writeRecurrenceBlob(t)
}

func (w taskWriter) writeRecurrenceBlob(t Task) {
	if w.ids[idxTaskRecurrence] == 0 {
		return
	}
	anchor := t.Start
	if anchor.IsZero() {
		anchor = t.Due
	}
	if anchor.IsZero() {
		anchor = t.RecurStart
	}
	if anchor.IsZero() {
		return
	}
	if blob, err := recurrence.FromRRule(t.RecurrenceRule, anchor); err == nil {
		w.p.Set(mapi.MakeTag(w.ids[idxTaskRecurrence], mapi.PtBinary), blob)
	}
}

// writeAssignment writes the assignment fields: the current keeper, the last
// assigner, the acceptance state, the creator flag and the last update instant.
func (w taskWriter) writeAssignment(t Task) {
	w.text(idxOwner, t.Owner)
	w.text(idxAssigner, t.Assigner)
	w.long(idxAcceptanceState, taskAcceptance(t))
	w.boolean(idxFCreator, t.FCreator)
	w.time(idxLastUpdate, t.LastUpdate)
}

// taskAcceptance is the acceptance state to store: the model's own value when set,
// otherwise 0 (not assigned), the default Outlook writes for an unassigned task.
func taskAcceptance(t Task) int32 {
	if defined(t.AcceptanceState, maxAcceptanceState) {
		// #nosec G115 -- the guard on the line above admits only 0..3
		return int32(t.AcceptanceState)
	}
	return 0
}

// FromProps reads a task from a message's properties.
func FromProps(props mapi.PropertyValues, resolve Resolver) (Task, error) {
	ids, err := resolve(false, taskNames)
	if err != nil {
		return Task{}, err
	}
	r := taskReader{props: props, ids: ids}
	t := New()
	r.readCore(&t)
	r.readSchedule(&t)
	r.readProgress(&t)
	r.readCategories(&t)
	r.readRecurrence(&t)
	r.readAssignment(&t)
	return t, nil
}

// taskReader reads a task's properties. A named property the store has no id for
// reads as absent.
type taskReader struct {
	props mapi.PropertyValues
	ids   []uint16
}

// named returns the tag of a named property, or 0 when the store has no id for it.
func (r taskReader) named(idx int, ty mapi.PropType) mapi.PropTag {
	if r.ids[idx] == 0 {
		return 0
	}
	return mapi.MakeTag(r.ids[idx], ty)
}

// readCore reads the subject, the body and the two handling levels.
func (r taskReader) readCore(t *Task) {
	t.Subject = strProp(r.props, mapi.PrSubject)
	t.Body = strProp(r.props, mapi.PrBody)
	if v, ok := longProp(r.props, mapi.PrImportance); ok {
		t.Importance = v
	}
	if v, ok := longProp(r.props, mapi.PrSensitivity); ok {
		t.Sensitivity = v
	}
}

// readSchedule reads the start, the due date and the reminder, preferring the
// task-specific date and falling back to the common one.
func (r taskReader) readSchedule(t *Task) {
	t.Start = firstTime(r.props, r.named(idxStartDate, mapi.PtSysTime), r.named(idxCommonStart, mapi.PtSysTime))
	t.Due = firstTime(r.props, r.named(idxDueDate, mapi.PtSysTime), r.named(idxCommonEnd, mapi.PtSysTime))
	t.ReminderSet = boolProp(r.props, r.named(idxReminderSet, mapi.PtBoolean))
	t.ReminderTime = timeProp(r.props, r.named(idxReminderTime, mapi.PtSysTime))
}

// readProgress reads the completion flag, the completion date, the status and the
// percentage.
func (r taskReader) readProgress(t *Task) {
	t.Complete = boolProp(r.props, r.named(idxComplete, mapi.PtBoolean))
	t.DateCompleted = timeProp(r.props, r.named(idxDateCompleted, mapi.PtSysTime))
	if v, ok := longProp(r.props, r.named(idxStatus, mapi.PtLong)); ok {
		t.Status = v
	}
	if pct, ok := typedProp[float64](r.props, r.named(idxPercent, mapi.PtDouble)); ok {
		t.PercentComplete = pct
	}
}

// readCategories reads the keyword list.
func (r taskReader) readCategories(t *Task) {
	if cats, ok := typedProp[[]string](r.props, r.named(idxKeywords, mapi.PtMvUnicode)); ok {
		t.Categories = cats
	}
}

// readRecurrence reads the stored RRULE text. When none is stored (a MAPI client
// authored the task and wrote only the MS-OXOCAL blob), it decodes the blob back to
// the RRULE so the EAS/webmail paths read the same recurrence a MAPI client wrote.
func (r taskReader) readRecurrence(t *Task) {
	t.OrdinalDate = timeProp(r.props, r.named(idxOrdinalDate, mapi.PtSysTime))
	t.SubOrdinalDate = strProp(r.props, r.named(idxSubOrdinalDate, mapi.PtUnicode))
	t.RecurStart = timeProp(r.props, r.named(idxRecurStart, mapi.PtSysTime))
	t.Regenerate = boolProp(r.props, r.named(idxRegenerate, mapi.PtBoolean))
	t.DeadOccur = boolProp(r.props, r.named(idxDeadOccurrence, mapi.PtBoolean))
	if v, ok := longProp(r.props, r.named(idxCalendarType, mapi.PtLong)); ok {
		t.CalendarType = v
	}
	t.IsLeapMonth = boolProp(r.props, r.named(idxIsLeapMonth, mapi.PtBoolean))
	if v, ok := longProp(r.props, r.named(idxFirstDayOfWeek, mapi.PtLong)); ok {
		t.FirstDayOfWeek = v
	}
	if s, ok := typedProp[string](r.props, r.named(idxRecurrenceRule, mapi.PtUnicode)); ok {
		t.RecurrenceRule = s
	}
	if t.RecurrenceRule != "" {
		return
	}
	blob, ok := typedProp[[]byte](r.props, r.named(idxTaskRecurrence, mapi.PtBinary))
	if !ok {
		return
	}
	if rule, ok := recurrence.ToRRule(blob); ok {
		t.RecurrenceRule = rule
	}
}

// readAssignment reads the current keeper, the last assigner, the acceptance state,
// the creator flag and the last update instant.
func (r taskReader) readAssignment(t *Task) {
	t.Owner = strProp(r.props, r.named(idxOwner, mapi.PtUnicode))
	t.Assigner = strProp(r.props, r.named(idxAssigner, mapi.PtUnicode))
	if v, ok := longProp(r.props, r.named(idxAcceptanceState, mapi.PtLong)); ok {
		t.AcceptanceState = v
	}
	t.FCreator = boolProp(r.props, r.named(idxFCreator, mapi.PtBoolean))
	t.LastUpdate = timeProp(r.props, r.named(idxLastUpdate, mapi.PtSysTime))
}

// typedProp returns a property's value when it is present and carries type T.
func typedProp[T any](p mapi.PropertyValues, tag mapi.PropTag) (T, bool) {
	if v, ok := p.Get(tag); ok {
		if tv, ok := v.(T); ok {
			return tv, true
		}
	}
	var zero T
	return zero, false
}

func strProp(p mapi.PropertyValues, tag mapi.PropTag) string {
	if v, ok := p.Get(tag); ok {
		switch s := v.(type) {
		case string:
			return s
		case []byte:
			return string(s)
		}
	}
	return ""
}

func longProp(p mapi.PropertyValues, tag mapi.PropTag) (int, bool) {
	if v, ok := p.Get(tag); ok {
		if n, ok := v.(int32); ok {
			return int(n), true
		}
	}
	return 0, false
}

func boolProp(p mapi.PropertyValues, tag mapi.PropTag) bool {
	if tag == 0 {
		return false
	}
	if v, ok := p.Get(tag); ok {
		if b, ok := v.(bool); ok {
			return b
		}
	}
	return false
}

func timeProp(p mapi.PropertyValues, tag mapi.PropTag) time.Time {
	if tag == 0 {
		return time.Time{}
	}
	if v, ok := p.Get(tag); ok {
		if nt, ok := v.(uint64); ok {
			return mapi.NTTimeToUnix(nt).UTC()
		}
	}
	return time.Time{}
}

func firstTime(p mapi.PropertyValues, primary, fallback mapi.PropTag) time.Time {
	if t := timeProp(p, primary); !t.IsZero() {
		return t
	}
	return timeProp(p, fallback)
}
