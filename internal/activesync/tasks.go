package activesync

import (
	"errors"
	"strconv"
	"strings"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcical"
	"hermex/internal/oxtask"
	"hermex/internal/wbxml"
)

var errInvalidTaskRecurrence = errors.New("invalid task recurrence")

// MS-ASTASK: a stored IPM.Task maps to and from the AirSync Tasks class through the
// shared oxtask model, so a task is the same object across webmail, ActiveSync, EWS,
// and a MAPI client. The recurrence is stored as an RRULE string (oxtask.RecurrenceRule,
// shared across protocols) and rendered to/from the MS-ASTASK Recurrence element here.

// taskAppData builds the AirSync ApplicationData for a stored task.
func taskAppData(st *objectstore.Store, objectID int64) (*wbxml.Node, error) {
	msg, err := st.OpenMessage(objectID)
	if err != nil {
		return nil, err
	}
	if contactStr(msg.Props, mapi.PrMessageClass) != oxtask.MessageClass {
		return nil, nil // not a task; nothing to stream
	}
	t, err := oxtask.FromProps(msg.Props, st.GetNamedPropIDs)
	if err != nil {
		return nil, err
	}
	data := wbxml.Elem(wbxml.ASData)
	appendTaskText(data, t)
	appendTaskDates(data, t)
	appendTaskFlag(data, wbxml.TKComplete, t.Complete, wbxml.TKDateCompleted, t.DateCompleted)
	appendTaskFlag(data, wbxml.TKReminderSet, t.ReminderSet, wbxml.TKReminderTime, t.ReminderTime)
	if len(t.Categories) > 0 {
		cats := make([]*wbxml.Node, 0, len(t.Categories))
		for _, c := range t.Categories {
			cats = append(cats, wbxml.Str(wbxml.TKCategory, c))
		}
		data.Children = append(data.Children, wbxml.Elem(wbxml.TKCategories, cats...))
	}
	if rec, ok := taskRecurrence(t); ok {
		data.Children = append(data.Children, rec)
	}
	if !t.OrdinalDate.IsZero() {
		data.Children = append(data.Children, wbxml.Str(wbxml.TKOrdinalDate, t.OrdinalDate.UTC().Format(easContactDate)))
	}
	if t.SubOrdinalDate != "" {
		data.Children = append(data.Children, wbxml.Str(wbxml.TKSubOrdinalDate, t.SubOrdinalDate))
	}
	return data, nil
}

// appendTaskFlag emits one boolean task field, followed by the timestamp that
// belongs to it when the flag is set and the timestamp is present.
func appendTaskFlag(data *wbxml.Node, flagTag wbxml.Tag, set bool, timeTag wbxml.Tag, when time.Time) {
	data.Children = append(data.Children, wbxml.Str(flagTag, boolStr(set)))
	if set && !when.IsZero() {
		data.Children = append(data.Children, wbxml.Str(timeTag, when.UTC().Format(easContactDate)))
	}
}

// appendTaskText emits the subject, the body and the two rating fields.
func appendTaskText(data *wbxml.Node, t oxtask.Task) {
	if t.Subject != "" {
		data.Children = append(data.Children, wbxml.Str(wbxml.TKSubject, t.Subject))
	}
	if t.Body != "" {
		data.Children = append(data.Children, wbxml.Elem(wbxml.ABBody,
			wbxml.Str(wbxml.ABType, "1"),
			wbxml.Str(wbxml.ABEstimatedDataSize, strconv.Itoa(len(t.Body))),
			wbxml.Opaque(wbxml.ABData, []byte(t.Body))))
	}
	if t.Importance >= 0 {
		data.Children = append(data.Children, wbxml.Str(wbxml.TKImportance, strconv.Itoa(t.Importance)))
	}
	if t.Sensitivity >= 0 {
		data.Children = append(data.Children, wbxml.Str(wbxml.TKSensitivity, strconv.Itoa(t.Sensitivity)))
	}
}

// appendTaskDates emits the start and due dates, each in its local and UTC form.
func appendTaskDates(data *wbxml.Node, t oxtask.Task) {
	if !t.Start.IsZero() {
		s := t.Start.UTC().Format(easContactDate)
		data.Children = append(data.Children, wbxml.Str(wbxml.TKStartDate, s), wbxml.Str(wbxml.TKUtcStartDate, s))
	}
	if !t.Due.IsZero() {
		s := t.Due.UTC().Format(easContactDate)
		data.Children = append(data.Children, wbxml.Str(wbxml.TKDueDate, s), wbxml.Str(wbxml.TKUtcDueDate, s))
	}
}

// taskRecurrence renders the task's RRULE as an MS-ASTASK Recurrence element, the
// Tasks code-page sibling of the MS-ASCAL Recurrence element calendar.go renders.
// The Type/DayOfWeek/WeekOfMonth/MonthOfYear semantics are shared with MS-ASCAL
// (Type 0 daily, 1 weekly, 2 monthly-by-day, 3 monthly-nth-weekday, 5 yearly-by-day,
// 6 yearly-nth-weekday); the recurrence is carried as RRULE text in the store, so a
// task authored in webmail reaches a device verbatim. ok is false when the task has
// no recurrence or the RRULE does not parse.
func taskRecurrence(t oxtask.Task) (*wbxml.Node, bool) {
	if t.RecurrenceRule == "" {
		return nil, false
	}
	rec, ok := oxcical.ParseRRule(t.RecurrenceRule)
	if !ok {
		return nil, false
	}
	typ, dayOfWeek := recurrenceType(rec)
	n := wbxml.Elem(wbxml.TKRecurrence, wbxml.Str(wbxml.TKRecurType, strconv.Itoa(typ)))
	// RecurStart is the first instance; fall back to the task's own start.
	anchor := t.RecurStart
	if anchor.IsZero() {
		anchor = t.Start
	}
	if !anchor.IsZero() {
		n.Children = append(n.Children, wbxml.Str(wbxml.TKRecurStart, anchor.UTC().Format(easContactDate)))
	}
	appendTaskRecurBounds(n, rec)
	n.Children = append(n.Children, wbxml.Str(wbxml.TKRecurInterval, strconv.Itoa(rec.Interval)))
	appendNonZero(n, wbxml.TKRecurDayOfWeek, dayOfWeek)
	appendNonZero(n, wbxml.TKRecurDayOfMonth, rec.MonthDay)
	if typ == 3 || typ == 6 { // nth-weekday of month/year
		appendNonZero(n, wbxml.TKRecurWeekOfMonth, easWeekOfMonth(rec.SetPos))
	}
	appendNonZero(n, wbxml.TKRecurMonthOfYear, rec.Month)
	appendTaskRecurMeta(n, t, typ)
	return n, true
}

func appendTaskRecurBounds(n *wbxml.Node, rec oxcical.Recurrence) {
	if !rec.Until.IsZero() {
		n.Children = append(n.Children, wbxml.Str(wbxml.TKRecurUntil, easCalTime(rec.Until)))
	} else if rec.Count > 0 {
		n.Children = append(n.Children, wbxml.Str(wbxml.TKRecurOccurrences, strconv.Itoa(rec.Count)))
	}
}

func appendTaskRecurMeta(n *wbxml.Node, t oxtask.Task, typ int) {
	if t.Regenerate {
		n.Children = append(n.Children, wbxml.Str(wbxml.TKRecurRegenerate, "1"))
	}
	if t.DeadOccur {
		n.Children = append(n.Children, wbxml.Str(wbxml.TKRecurDeadOccur, "1"))
	}
	if typ == 2 || typ == 3 || typ == 5 || typ == 6 {
		if t.CalendarType >= 0 {
			n.Children = append(n.Children, wbxml.Str(wbxml.TKCalendarType, strconv.Itoa(t.CalendarType)))
		}
		if t.IsLeapMonth {
			n.Children = append(n.Children, wbxml.Str(wbxml.TKIsLeapMonth, "1"))
		}
	}
	// [MS-ASTASK] 2.2.2.13 requires FirstDayOfWeek on weekly recurrences (Type 1).
	if typ == 1 {
		dow := max(t.FirstDayOfWeek, 0)
		n.Children = append(n.Children, wbxml.Str(wbxml.TKFirstDayOfWeek, strconv.Itoa(dow)))
	}
}

// appendNonZero emits one numeric recurrence field, skipping a zero value.
func appendNonZero(n *wbxml.Node, tag wbxml.Tag, v int) {
	if v != 0 {
		n.Children = append(n.Children, wbxml.Str(tag, strconv.Itoa(v)))
	}
}

// easWeekOfMonth maps an RRULE BYSETPOS to the EAS WeekOfMonth, which encodes
// "last" as week 5.
func easWeekOfMonth(setPos int) int {
	if setPos < 0 {
		return 5
	}
	return setPos
}

// parseTaskRecurrence decodes an MS-ASTASK Recurrence element back to an RRULE
// string and extended task metadata ([MS-ASTASK] 2.2.2.29). Returns ok=false
// when absent, or an error for invalid Type/WeekOfMonth/CalendarType combinations.
func parseTaskRecurrence(data *wbxml.Node, t *oxtask.Task) (bool, error) {
	rec := data.Child(wbxml.TKRecurrence)
	if rec == nil {
		return false, nil
	}
	typeStr := strings.TrimSpace(rec.ChildText(wbxml.TKRecurType))
	freq, ok := easRecurFreq[typeStr]
	if !ok {
		return false, errInvalidTaskRecurrence
	}
	r := oxcical.Recurrence{Freq: freq, Interval: 1}
	if err := parseTaskWeekOfMonth(rec, typeStr, &r); err != nil {
		return false, err
	}
	if err := parseTaskCalendarType(rec, typeStr, t); err != nil {
		return false, err
	}
	setPositive(rec, wbxml.TKRecurInterval, &r.Interval)
	setPositive(rec, wbxml.TKRecurOccurrences, &r.Count)
	// MS-ASTASK bounds: DayOfMonth 1-31, MonthOfYear 1-12, DayOfWeek a 7-bit mask.
	setInRange(rec, wbxml.TKRecurDayOfMonth, 1, 31, &r.MonthDay)
	setInRange(rec, wbxml.TKRecurMonthOfYear, 1, 12, &r.Month)
	if until, ok := parseEASCalTime(rec.ChildText(wbxml.TKRecurUntil)); ok {
		r.Until = until
	}
	var mask int
	if setInRange(rec, wbxml.TKRecurDayOfWeek, 1, 127, &mask); mask > 0 {
		r.Weekdays = bitmaskWeekdays(mask)
	}
	parseTaskRecurMeta(rec, t)
	t.RecurrenceRule = rruleFromRecurrence(r)
	return true, nil
}

func parseTaskWeekOfMonth(rec *wbxml.Node, typeStr string, r *oxcical.Recurrence) error {
	node := rec.Child(wbxml.TKRecurWeekOfMonth)
	if node == nil {
		return nil
	}
	if typeStr != "3" && typeStr != "6" {
		return errInvalidTaskRecurrence
	}
	n, err := strconv.Atoi(strings.TrimSpace(node.Text))
	if err != nil || n < 1 || n > 5 {
		return errInvalidTaskRecurrence
	}
	if n == 5 {
		r.SetPos = -1
	} else {
		r.SetPos = n
	}
	return nil
}

func parseTaskCalendarType(rec *wbxml.Node, typeStr string, t *oxtask.Task) error {
	node := rec.Child(wbxml.TKCalendarType)
	if node == nil {
		return nil
	}
	if typeStr != "2" && typeStr != "3" && typeStr != "5" && typeStr != "6" {
		return errInvalidTaskRecurrence
	}
	n, err := strconv.Atoi(strings.TrimSpace(node.Text))
	if err != nil || n < 0 || n > 23 {
		return errInvalidTaskRecurrence
	}
	t.CalendarType = n
	return nil
}

func parseTaskRecurMeta(rec *wbxml.Node, t *oxtask.Task) {
	if s := rec.ChildText(wbxml.TKRecurStart); s != "" {
		if tm, ok := parseInstanceIDTime(s); ok {
			t.RecurStart = tm
		}
	}
	t.Regenerate = rec.ChildText(wbxml.TKRecurRegenerate) == "1"
	t.DeadOccur = rec.ChildText(wbxml.TKRecurDeadOccur) == "1"
	t.IsLeapMonth = rec.ChildText(wbxml.TKIsLeapMonth) == "1"
	setInRange(rec, wbxml.TKFirstDayOfWeek, 0, 6, &t.FirstDayOfWeek)
}

// setPositive reads one recurrence count field, keeping the current value when
// the device sent nothing, a non-number, or a value below one.
func setPositive(rec *wbxml.Node, tag wbxml.Tag, dst *int) {
	if n, err := strconv.Atoi(rec.ChildText(tag)); err == nil && n > 0 {
		*dst = n
	}
}

// setInRange reads one recurrence field, keeping the current value when the device
// sent nothing, a non-number, or a value outside lo..hi.
func setInRange(rec *wbxml.Node, tag wbxml.Tag, lo, hi int, dst *int) {
	if n, err := strconv.Atoi(rec.ChildText(tag)); err == nil && n >= lo && n <= hi {
		*dst = n
	}
}

// easRecurFreq maps the MS-ASTASK RecurrenceType ([MS-ASTASK] 2.2.2.29) to the
// RRULE frequency: 0 daily, 1 weekly, 2 monthly, 3 monthly-nth, 5 yearly, 6 yearly-nth.
var easRecurFreq = map[string]string{
	"0": "DAILY",
	"1": "WEEKLY",
	"2": "MONTHLY",
	"3": "MONTHLY",
	"5": "YEARLY",
	"6": "YEARLY",
}

// rruleFromRecurrence renders a neutral recurrence back to the RRULE text the store
// holds. It covers the shapes taskRecurrence emits (DAILY/WEEKLY/MONTHLY/YEARLY with
// INTERVAL, COUNT/UNTIL, BYDAY, BYMONTHDAY, BYMONTH); nth-weekday round-trips via
// BYDAY with an ordinal prefix only when SetPos is set, matching how ParseRRule reads it.
func rruleFromRecurrence(r oxcical.Recurrence) string {
	parts := []string{"FREQ=" + r.Freq}
	if r.Interval > 1 {
		parts = append(parts, "INTERVAL="+strconv.Itoa(r.Interval))
	}
	if r.Count > 0 {
		parts = append(parts, "COUNT="+strconv.Itoa(r.Count))
	}
	if !r.Until.IsZero() {
		parts = append(parts, "UNTIL="+r.Until.UTC().Format("20060102T150405Z"))
	}
	if len(r.Weekdays) > 0 {
		parts = append(parts, "BYDAY="+byDay(r))
	}
	if r.MonthDay != 0 {
		parts = append(parts, "BYMONTHDAY="+strconv.Itoa(r.MonthDay))
	}
	if r.Month != 0 {
		parts = append(parts, "BYMONTH="+strconv.Itoa(r.Month))
	}
	return strings.Join(parts, ";")
}

// byDay renders the BYDAY value list, each weekday carrying the SetPos ordinal
// when one is set.
func byDay(r oxcical.Recurrence) string {
	days := make([]string, len(r.Weekdays))
	for i, d := range r.Weekdays {
		if r.SetPos != 0 {
			d = strconv.Itoa(r.SetPos) + d
		}
		days[i] = d
	}
	return strings.Join(days, ",")
}

// bitmaskWeekdays expands an EAS DayOfWeek bitmask (Sunday 1 .. Saturday 64) back to
// the BYDAY weekday tokens ParseRRule yields.
func bitmaskWeekdays(mask int) []string {
	bits := []struct {
		mask int
		tok  string
	}{
		{1, "SU"}, {2, "MO"}, {4, "TU"}, {8, "WE"}, {16, "TH"}, {32, "FR"}, {64, "SA"},
	}
	var out []string
	for _, b := range bits {
		if mask&b.mask != 0 {
			out = append(out, b.tok)
		}
	}
	return out
}

// parseTaskItem decodes a device's task ApplicationData into the shared model.
func parseTaskItem(data *wbxml.Node) (oxtask.Task, error) {
	t := oxtask.New()
	t.Subject = data.ChildText(wbxml.TKSubject)
	t.Body = airSyncBody(data)
	// MS-ASTASK: Importance 0-2, Sensitivity 0-3.
	setInRange(data, wbxml.TKImportance, 0, 2, &t.Importance)
	setInRange(data, wbxml.TKSensitivity, 0, 3, &t.Sensitivity)
	t.Start = taskDate(data, wbxml.TKUtcStartDate, wbxml.TKStartDate)
	t.Due = taskDate(data, wbxml.TKUtcDueDate, wbxml.TKDueDate)
	t.Complete = data.ChildText(wbxml.TKComplete) == "1"
	setTaskTime(data, wbxml.TKDateCompleted, &t.DateCompleted)
	t.ReminderSet = data.ChildText(wbxml.TKReminderSet) == "1"
	setTaskTime(data, wbxml.TKReminderTime, &t.ReminderTime)
	setTaskTime(data, wbxml.TKOrdinalDate, &t.OrdinalDate)
	t.SubOrdinalDate = data.ChildText(wbxml.TKSubOrdinalDate)
	t.Categories = listChildText(data, wbxml.TKCategories, wbxml.TKCategory)
	if _, err := parseTaskRecurrence(data, &t); err != nil {
		return oxtask.Task{}, err
	}
	return t, nil
}

// setTaskTime reads one task date in the MS-ASTASK format, leaving the field
// untouched when the device sent nothing or sent an unparsable value.
func setTaskTime(data *wbxml.Node, tag wbxml.Tag, dst *time.Time) {
	if tm, err := time.Parse(easContactDate, data.ChildText(tag)); err == nil {
		*dst = tm.UTC()
	}
}

// taskDate reads a task date, preferring the UTC field and falling back to the local.
func taskDate(data *wbxml.Node, utcTag, localTag wbxml.Tag) time.Time {
	for _, tag := range []wbxml.Tag{utcTag, localTag} {
		if s := data.ChildText(tag); s != "" {
			if tm, err := time.Parse(easContactDate, s); err == nil {
				return tm.UTC()
			}
		}
	}
	return time.Time{}
}

// parseTaskProps decodes a device's task ApplicationData through the shared task
// model, which stamps the task message class itself.
func parseTaskProps(st *objectstore.Store, data *wbxml.Node) (mapi.PropertyValues, error) {
	t, err := parseTaskItem(data)
	if err != nil {
		return nil, err
	}
	return oxtask.ToProps(t, st.GetNamedPropIDs)
}
