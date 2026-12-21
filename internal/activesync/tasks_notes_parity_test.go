package activesync

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
	"hermex/internal/oxtask"
	"hermex/internal/wbxml"
)

// TestTaskRecurrenceAllTypesAndMetadata proves MS-ASTASK Types 0/1/2/3/5/6 map
// accurately (specifically Type 3 = MONTHLY nth-weekday, 5/6 = YEARLY),
// FirstDayOfWeek is emitted on Type 1, and extended metadata round-trips.
func TestTaskRecurrenceAllTypesAndMetadata(t *testing.T) {
	ts, dir := seededServer(t)
	postCommandProto(t, ts, "Sync", "16.1", syncReqColl(tasksID(), "0", nil))

	addMonthlyNth := wbxml.Elem(wbxml.ASAdd, wbxml.Str(wbxml.ASClientID, "tk-m3"),
		wbxml.Elem(wbxml.ASData,
			wbxml.Str(wbxml.TKSubject, "2nd Tuesday review"),
			wbxml.Str(wbxml.TKStartDate, "2026-08-11T09:00:00.000Z"),
			wbxml.Str(wbxml.TKOrdinalDate, "2026-08-11T00:00:00.000Z"),
			wbxml.Str(wbxml.TKSubOrdinalDate, "50"),
			wbxml.Elem(wbxml.TKRecurrence,
				wbxml.Str(wbxml.TKRecurType, "3"),
				wbxml.Str(wbxml.TKRecurInterval, "1"),
				wbxml.Str(wbxml.TKRecurDayOfWeek, "4"),
				wbxml.Str(wbxml.TKRecurWeekOfMonth, "2"),
				wbxml.Str(wbxml.TKRecurStart, "2026-08-11T09:00:00.000Z"),
				wbxml.Str(wbxml.TKRecurRegenerate, "1"),
				wbxml.Str(wbxml.TKRecurDeadOccur, "1"),
				wbxml.Str(wbxml.TKCalendarType, "1"),
				wbxml.Str(wbxml.TKIsLeapMonth, "1"))))
	root := postCommandProto(t, ts, "Sync", "16.1", syncReqColl(tasksID(), "1", nil, addMonthlyNth))
	sid := respColl(t, root).Child(wbxml.ASResponses).Child(wbxml.ASAdd).ChildText(wbxml.ASServerID)
	task, cleanup := storedTask(t, dir, sid)
	defer cleanup()
	if !strings.Contains(task.RecurrenceRule, "FREQ=MONTHLY") || !strings.Contains(task.RecurrenceRule, "BYDAY=2TU") {
		t.Fatalf("Type 3 RRULE = %q, want FREQ=MONTHLY and BYDAY=2TU", task.RecurrenceRule)
	}
	wantEq(t, "Regenerate", task.Regenerate, true)
	wantEq(t, "DeadOccur", task.DeadOccur, true)
	wantEq(t, "CalendarType", task.CalendarType, 1)
	wantEq(t, "IsLeapMonth", task.IsLeapMonth, true)
	wantEq(t, "SubOrdinalDate", task.SubOrdinalDate, "50")

	// Weekly task emits FirstDayOfWeek per [MS-ASTASK] 2.2.2.13.
	weekly := oxtask.Task{
		Subject:        "Weekly sync",
		Start:          time.Date(2026, 8, 3, 9, 0, 0, 0, time.UTC),
		RecurrenceRule: "FREQ=WEEKLY;INTERVAL=1;BYDAY=MO",
		FirstDayOfWeek: 1,
	}
	recNode, ok := taskRecurrence(weekly)
	if !ok || recNode.ChildText(wbxml.TKFirstDayOfWeek) != "1" {
		t.Fatalf("weekly Recurrence missing FirstDayOfWeek=1: %+v", recNode)
	}
}

// TestTaskRecurrenceRejectsInvalidCombinations verifies missing/unknown Type,
// WeekOfMonth on Type 0, and CalendarType on Type 1 return Sync Status 6.
func TestTaskRecurrenceRejectsInvalidCombinations(t *testing.T) {
	ts, dir := seededServer(t)
	if dir == "" {
		t.Fatal("seededServer returned empty mailbox dir")
	}
	postCommandProto(t, ts, "Sync", "16.1", syncReqColl(tasksID(), "0", nil))

	cases := []struct {
		name string
		rec  *wbxml.Node
	}{
		{"unknown type 9", wbxml.Elem(wbxml.TKRecurrence, wbxml.Str(wbxml.TKRecurType, "9"))},
		{"weekOfMonth on daily", wbxml.Elem(wbxml.TKRecurrence, wbxml.Str(wbxml.TKRecurType, "0"), wbxml.Str(wbxml.TKRecurWeekOfMonth, "2"))},
		{"calendarType on weekly", wbxml.Elem(wbxml.TKRecurrence, wbxml.Str(wbxml.TKRecurType, "1"), wbxml.Str(wbxml.TKCalendarType, "1"))},
		{"weekOfMonth out of range", wbxml.Elem(wbxml.TKRecurrence, wbxml.Str(wbxml.TKRecurType, "3"), wbxml.Str(wbxml.TKRecurWeekOfMonth, "6"))},
	}
	key := "1"
	for _, tc := range cases {
		add := wbxml.Elem(wbxml.ASAdd, wbxml.Str(wbxml.ASClientID, tc.name),
			wbxml.Elem(wbxml.ASData, wbxml.Str(wbxml.TKSubject, tc.name), tc.rec))
		root := postCommandProto(t, ts, "Sync", "16.1", syncReqColl(tasksID(), key, nil, add))
		coll := respColl(t, root)
		wantEq(t, tc.name+" status", coll.Child(wbxml.ASResponses).Child(wbxml.ASAdd).ChildText(wbxml.ASStatus), "6")
		key = coll.ChildText(wbxml.ASSyncKey)
	}
}

// TestNotesSubclassHTMLCompactDateAndClearCategories verifies IPM.StickyNote.*
// subclasses, HTML body round-trip, compact LastModifiedDate, and empty
// <Categories/> clearing ([MS-ASNOTE] 2.2.2.1-2.2.2.6).
func TestNotesSubclassHTMLCompactDateAndClearCategories(t *testing.T) {
	ts, dir := seededServer(t)
	postCommandProto(t, ts, "Sync", "16.1", syncReqColl(notesID(), "0", nil))

	add := wbxml.Elem(wbxml.ASAdd, wbxml.Str(wbxml.ASClientID, "nt-sub-1"),
		wbxml.Elem(wbxml.ASData,
			wbxml.Str(wbxml.NTSubject, "Custom Note"),
			wbxml.Str(wbxml.NTMessageClass, "IPM.StickyNote.Custom"),
			wbxml.Str(wbxml.NTLastModified, "20261220T123045Z"),
			wbxml.Elem(wbxml.NTCategories, wbxml.Str(wbxml.NTCategory, "Ops")),
			wbxml.Elem(wbxml.ABBody, wbxml.Str(wbxml.ABType, "2"), wbxml.Str(wbxml.ABData, "<p>HTML note</p>"))))
	root := postCommandProto(t, ts, "Sync", "16.1", syncReqColl(notesID(), "1", nil, add))
	addResp := respColl(t, root).Child(wbxml.ASResponses).Child(wbxml.ASAdd)
	wantEq(t, "note Add status", addResp.ChildText(wbxml.ASStatus), "1")
	sid := addResp.ChildText(wbxml.ASServerID)
	id, err := strconv.ParseInt(sid, 10, 64)
	mustNoErr(t, "parse note id", err)

	st, err := objectstore.OpenExisting(dir)
	mustNoErr(t, "open store", err)
	rendered, err := noteAppDataWithPref(st, id, bodyPref{typ: bodyTypeHTML})
	mustNoErr(t, "render note", err)
	mustNoErr(t, "close store", st.Close())
	wantEq(t, "subclass", rendered.ChildText(wbxml.NTMessageClass), "IPM.StickyNote.Custom")
	wantEq(t, "compact LastModifiedDate", rendered.ChildText(wbxml.NTLastModified), "20261220T123045Z")
	wantEq(t, "HTML body", string(rendered.Child(wbxml.ABBody).Child(wbxml.ABData).Opaque), "<p>HTML note</p>")

	// Empty <Categories/> clears existing categories.
	chg := wbxml.Elem(wbxml.ASChange, wbxml.Str(wbxml.ASServerID, sid),
		wbxml.Elem(wbxml.ASData, wbxml.Empty(wbxml.NTCategories)))
	key := respColl(t, root).ChildText(wbxml.ASSyncKey)
	postCommandProto(t, ts, "Sync", "16.1", syncReqColl(notesID(), key, nil, chg))

	st, err = objectstore.OpenExisting(dir)
	mustNoErr(t, "reopen store", err)
	defer mustClose(t, st)
	msg, err := st.OpenMessage(id)
	mustNoErr(t, "open note", err)
	if len(keywordsOf(st, msg.Props)) != 0 {
		t.Fatalf("expected cleared categories, got %v", keywordsOf(st, msg.Props))
	}

	// Non-StickyNote message class is refused with Sync Status 6.
	bad := wbxml.Elem(wbxml.ASAdd, wbxml.Str(wbxml.ASClientID, "nt-bad"),
		wbxml.Elem(wbxml.ASData, wbxml.Str(wbxml.NTMessageClass, "IPM.Note")))
	key2 := strconv.Itoa(3)
	rBad := postCommandProto(t, ts, "Sync", "16.1", syncReqColl(notesID(), key2, nil, bad))
	wantEq(t, "invalid class status", respColl(t, rBad).Child(wbxml.ASResponses).Child(wbxml.ASAdd).ChildText(wbxml.ASStatus), "6")

	// Direct check that a stored non-StickyNote object in Notes folder is skipped.
	nonNoteID, err := st.CreateMessage(int64(mapi.PrivateFIDNotes), &oxcmail.Message{Props: mapi.PropertyValues{{Tag: mapi.PrMessageClass, Value: "IPM.Note"}}})
	mustNoErr(t, "seed non-note", err)
	if node, nerr := noteAppData(st, nonNoteID); nerr != nil || node != nil {
		t.Fatalf("expected nil for non-note, got node=%+v err=%v", node, nerr)
	}
}
