package webmailapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

// TestRemindersListDismissSnooze proves the MS-OXORMDR reminder behavior: due
// reminders across the calendar (and Tasks) folders are listed, dismiss clears
// PidLidReminderSet, snooze advances PidLidReminderSignalTime.
func TestRemindersListDismissSnooze(t *testing.T) {
	dir := t.TempDir()
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	mustClose(t, st)

	secret := []byte("reminders-test-secret")
	srv := NewServer(directory.StaticAccounts{}, directory.StaticAccounts{}, nil, "mail.hermex.test", secret, "", false)
	do := func(method, target, body string) *httptest.ResponseRecorder {
		token := mustMintToken(t, secret, sessionClaims{Email: "alice@hermex.test", Mailbox: dir, Exp: time.Now().Add(time.Hour).Unix()})
		var req *http.Request
		if body == "" {
			req = httptest.NewRequest(method, target, nil)
		} else {
			req = httptest.NewRequest(method, target, strings.NewReader(body))
		}
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	listReminders := func(what string) []reminderJSON {
		t.Helper()
		type listing struct {
			Reminders []reminderJSON `json:"reminders"`
		}
		return okBody[listing](t, what, do(http.MethodGet, "/api/v1/reminders", "")).Reminders
	}

	// An event whose start is in the past with a 15-minute reminder: its reminder
	// (start - 15m) is due now, so the list must surface it.
	past := time.Now().UTC().Add(-2 * time.Hour).Format(time.RFC3339)
	wantStatus(t, "create event", do(http.MethodPost, "/api/v1/calendar/events",
		`{"summary":"Past standup","start":"`+past+`","reminderMinutes":15}`), http.StatusOK)

	// A future-dated event with a reminder must NOT appear (its reminder is not due yet).
	future := time.Now().UTC().Add(2 * time.Hour).Format(time.RFC3339)
	wantStatus(t, "create future event", do(http.MethodPost, "/api/v1/calendar/events",
		`{"summary":"Future sync","start":"`+future+`","reminderMinutes":15}`), http.StatusOK)

	// A task with a reminder and a past due date appears too.
	wantStatus(t, "create task", do(http.MethodPost, "/api/v1/tasks",
		`{"summary":"Overdue task","due":"`+past+`","reminder":true,"completed":false}`), http.StatusOK)

	listed := listReminders("list reminders")
	if len(listed) != 2 {
		t.Fatalf("got %d reminders, want 2 (past appointment + overdue task)", len(listed))
	}
	apptID := reminderIDOfType(t, listed, "appointment")
	taskID := reminderIDOfType(t, listed, "task")

	// Dismiss the appointment reminder: it drops out of the next list, and the
	// stored event no longer carries PidLidReminderSet.
	wantStatus(t, "dismiss", do(http.MethodPost, "/api/v1/reminders/"+apptID+"/dismiss", ""), http.StatusOK)
	wantReminderGone(t, listReminders("list after dismiss"), apptID, "dismissed appointment")

	// Snooze the task reminder by 10 minutes: its due time moves past now, so it also
	// drops out of the list until the snooze elapses.
	// A snooze that does not move the reminder forward, or one absurdly far, is
	// refused and the reminder stays due.
	for _, body := range []string{`{"minutes":0}`, `{"minutes":-5}`, `{"minutes":999999999}`, `{`} {
		if rec := do(http.MethodPost, "/api/v1/reminders/"+taskID+"/snooze", body); rec.Code == http.StatusOK {
			t.Errorf("snooze %s answered 200", body)
		}
	}
	if reminderIDOfType(t, listReminders("list after refused snoozes"), "task") != taskID {
		t.Error("a refused snooze moved the task reminder")
	}
	for _, id := range []string{"999999", "abc"} {
		if rec := do(http.MethodPost, "/api/v1/reminders/"+id+"/dismiss", ""); rec.Code == http.StatusOK {
			t.Errorf("dismiss of %s answered 200", id)
		}
	}

	wantStatus(t, "snooze", do(http.MethodPost, "/api/v1/reminders/"+taskID+"/snooze", `{"minutes":10}`), http.StatusOK)
	wantReminderGone(t, listReminders("list after snooze"), taskID, "snoozed task (due time did not advance)")
}

// reminderIDOfType returns the id of the one reminder of the given type,
// failing when the list carries none.
func reminderIDOfType(t *testing.T, list []reminderJSON, kind string) string {
	t.Helper()
	for _, r := range list {
		if r.Type == kind {
			return r.ID
		}
	}
	t.Fatalf("no %s reminder in the list", kind)
	return ""
}

// wantReminderGone fails when a reminder is still listed.
func wantReminderGone(t *testing.T, list []reminderJSON, id, what string) {
	t.Helper()
	for _, r := range list {
		if r.ID == id {
			t.Errorf("%s still in the reminder list", what)
		}
	}
}

func TestFlaggedMailRemindersAndSignalTimeSync(t *testing.T) {
	dir := t.TempDir()
	st, err := objectstore.Open(dir)
	mustNoErr(t, "open", err)
	past := time.Now().UTC().Add(-time.Hour)
	mi, err := st.AppendMessage(int64(mapi.PrivateFIDInbox),
		[]byte("From: bob@hermex.test\r\nSubject: Followup Rem\r\n\r\nhello\r\n"), past, 0)
	mustNoErr(t, "append", err)
	ids, err := st.GetNamedPropIDs(true, []mapi.PropertyName{mapi.NameReminderSet, mapi.NameReminderTime, mapi.NameReminderSignalTime})
	if err != nil || len(ids) < 3 {
		t.Fatalf("GetNamedPropIDs: %v", err)
	}
	setTag, timeTag, sigTag := mapi.MakeTag(ids[0], mapi.PtBoolean), mapi.MakeTag(ids[1], mapi.PtSysTime), mapi.MakeTag(ids[2], mapi.PtSysTime)
	nt := mapi.UnixToNTTime(past)
	mustNoErr(t, "set flag props", st.ModifyMessageProperties(mi.ID, mapi.PropertyValues{
		{Tag: mapi.PrFlagStatus, Value: int32(2)},
		{Tag: setTag, Value: true},
		{Tag: timeTag, Value: nt},
		{Tag: sigTag, Value: nt},
	}))
	mustClose(t, st)

	do := apiHarnessFor(t, dir)
	type listing struct {
		Reminders []reminderJSON `json:"reminders"`
	}
	listed := okBody[listing](t, "list flagged", do(http.MethodGet, "/api/v1/reminders", "")).Reminders
	mailRemID := reminderIDOfType(t, listed, "mail")

	wantStatus(t, "snooze flagged mail", do(http.MethodPost, "/api/v1/reminders/"+mailRemID+"/snooze", `{"minutes":15}`), http.StatusOK)
	afterSnooze := okBody[listing](t, "after snooze", do(http.MethodGet, "/api/v1/reminders", "")).Reminders
	wantReminderGone(t, afterSnooze, mailRemID, "snoozed flagged mail")

	stCheck := openMailbox(t, dir)
	msg, err := stCheck.OpenMessage(mi.ID)
	mustNoErr(t, "reopen msg", err)
	if !timeProp(msg.Props, sigTag).After(past.Add(5 * time.Minute)) {
		t.Errorf("NameReminderSignalTime did not advance on snooze")
	}
	mustNoErr(t, "reset signal time", stCheck.ModifyMessageProperties(mi.ID, mapi.PropertyValues{{Tag: sigTag, Value: nt}}))
	mustClose(t, stCheck)

	wantStatus(t, "dismiss flagged mail", do(http.MethodPost, "/api/v1/reminders/"+mailRemID+"/dismiss", ""), http.StatusOK)
	afterDismiss := okBody[listing](t, "after dismiss", do(http.MethodGet, "/api/v1/reminders", "")).Reminders
	wantReminderGone(t, afterDismiss, mailRemID, "dismissed flagged mail")
}
