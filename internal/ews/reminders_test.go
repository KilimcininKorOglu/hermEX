package ews

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/oxews"
)

func seedCalendarAndTaskReminders(t *testing.T, ts *httptest.Server, dir string) (calID, calCK, mailSubID string) {
	t.Helper()
	past := time.Now().UTC().Add(-2 * time.Hour)
	pastEnd := past.Add(time.Hour)
	calReq := createCalendarReq("SendToNone",
		`<t:Subject>Past Cal Rem</t:Subject>`+
			`<t:ReminderIsSet>true</t:ReminderIsSet><t:ReminderMinutesBeforeStart>15</t:ReminderMinutesBeforeStart>`+
			`<t:Start>`+past.Format(time.RFC3339)+`</t:Start><t:End>`+pastEnd.Format(time.RFC3339)+`</t:End>`)
	resp, calOut := soapPost(t, ts, calReq, true)
	wantEq(t, "CreateItem Calendar HTTP", resp.StatusCode, http.StatusOK)
	calID, calCK = extractItemIDKey(t, calOut)

	taskReq := createTaskReq(`<t:Subject>Past Task Rem</t:Subject>` +
		`<t:ReminderIsSet>true</t:ReminderIsSet><t:ReminderDueBy>` + past.Format(time.RFC3339) + `</t:ReminderDueBy>` +
		`<t:DueDate>` + pastEnd.Format(time.RFC3339) + `</t:DueDate>`)
	respTask, taskOut := soapPost(t, ts, taskReq, true)
	wantEq(t, "CreateItem Task HTTP", respTask.StatusCode, http.StatusOK)
	if !strings.Contains(taskOut, "NoError") {
		t.Fatalf("CreateItem Task failed:\n%s", taskOut)
	}

	mailSubID = seedFlaggedMailReminder(t, ts, dir, "Flagged Inbox Mail", int64(mapi.PrivateFIDInbox), past)
	subFolderID := createUserFolderEWS(t, ts, "inbox", "Followups")
	subFID, err := decodeFolderIDOrFail(t, subFolderID)
	if err != nil {
		t.Fatalf("decode folder id: %v", err)
	}
	seedFlaggedMailReminder(t, ts, dir, "Flagged Subfolder Mail", subFID, past)
	return calID, calCK, mailSubID
}

func createUserFolderEWS(t *testing.T, ts *httptest.Server, parent, name string) string {
	t.Helper()
	resp, out := soapPost(t, ts, createFolderReq(parent, name), true)
	wantEq(t, "CreateFolder HTTP", resp.StatusCode, http.StatusOK)
	m := folderIDRE.FindStringSubmatch(out)
	if len(m) != 2 {
		t.Fatalf("CreateFolder missing FolderId:\n%s", out)
	}
	return m[1]
}

func decodeFolderIDOrFail(t *testing.T, ewsID string) (int64, error) {
	t.Helper()
	stID, owner, err := oxews.DecodeFolderID(ewsID)
	if owner != "" || err != nil {
		return 0, err
	}
	return stID, nil
}

func seedFlaggedMailReminder(t *testing.T, ts *httptest.Server, dir, subject string, fid int64, remTime time.Time) string {
	t.Helper()
	st := mustOpenStore(t, dir)
	mi, err := st.AppendMessage(fid,
		[]byte("From: sender@hermex.test\r\nTo: alice@hermex.test\r\nSubject: "+subject+"\r\n\r\nFlagged body\r\n"),
		remTime, 0)
	if err != nil {
		t.Fatalf("AppendMessage: %v", err)
	}
	ids, err := st.GetNamedPropIDs(true, []mapi.PropertyName{mapi.NameReminderSet, mapi.NameReminderTime, mapi.NameReminderSignalTime})
	if err != nil || len(ids) < 3 {
		t.Fatalf("GetNamedPropIDs: %v", err)
	}
	nt := mapi.UnixToNTTime(remTime)
	err = st.ModifyMessageProperties(mi.ID, mapi.PropertyValues{
		{Tag: mapi.PrFlagStatus, Value: int32(2)},
		{Tag: mapi.MakeTag(ids[0], mapi.PtBoolean), Value: true},
		{Tag: mapi.MakeTag(ids[1], mapi.PtSysTime), Value: nt},
		{Tag: mapi.MakeTag(ids[2], mapi.PtSysTime), Value: nt},
	})
	if err != nil {
		t.Fatalf("ModifyMessageProperties: %v", err)
	}
	mustCloseStore(t, st)
	return findMailIDBySubject(t, ts, fid, subject)
}

func findMailIDBySubject(t *testing.T, ts *httptest.Server, fid int64, subject string) string {
	t.Helper()
	ewsFID := oxews.EncodeFolderID(fid)
	req := wrapRequest(`<FindItem xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `" Traversal="Shallow">` +
		`<ItemShape><t:BaseShape>IdOnly</t:BaseShape></ItemShape>` +
		`<ParentFolderIds><t:FolderId Id="` + ewsFID + `"/></ParentFolderIds></FindItem>`)
	resp, out := soapPost(t, ts, req, true)
	wantEq(t, "FindItem HTTP", resp.StatusCode, http.StatusOK)
	if !strings.Contains(out, "NoError") || subject == "" {
		t.Fatalf("FindItem failed for %s:\n%s", subject, out)
	}
	id, ck := extractItemIDKey(t, out)
	if ck == "" {
		t.Fatal("empty ChangeKey")
	}
	return id
}

func getRemindersSOAP(t *testing.T, ts *httptest.Server, rtype, begin, end string, maxItems int) string {
	t.Helper()
	var b strings.Builder
	b.WriteString(`<GetReminders xmlns="` + nsMessages + `">`)
	if begin != "" {
		b.WriteString(`<BeginTime>` + begin + `</BeginTime>`)
	}
	if end != "" {
		b.WriteString(`<EndTime>` + end + `</EndTime>`)
	}
	if maxItems != 0 {
		b.WriteString(`<MaxItems>` + strconv.Itoa(maxItems) + `</MaxItems>`)
	}
	if rtype != "" {
		b.WriteString(`<ReminderType>` + rtype + `</ReminderType>`)
	}
	b.WriteString(`</GetReminders>`)
	resp, out := soapPost(t, ts, wrapRequest(b.String()), true)
	wantEq(t, "GetReminders HTTP", resp.StatusCode, http.StatusOK)
	return out
}

func TestGetRemindersFiltersAndAdversarialArgs(t *testing.T) {
	ts, dir := seededEWS(t)
	seedCalendarAndTaskReminders(t, ts, dir)

	allOut := getRemindersSOAP(t, ts, "All", "", "", 0)
	for i := range []string{"Past Cal Rem", "Past Task Rem", "Flagged Inbox Mail", "Flagged Subfolder Mail"} {
		want := []string{"Past Cal Rem", "Past Task Rem", "Flagged Inbox Mail", "Flagged Subfolder Mail"}[i]
		if !strings.Contains(allOut, want) {
			t.Errorf("GetReminders All missing %q:\n%s", want, allOut)
		}
	}
	now := time.Now().UTC()
	curOut := getRemindersSOAP(t, ts, "Current", now.Add(-4*time.Hour).Format(time.RFC3339), now.Add(time.Hour).Format(time.RFC3339), 0)
	if !strings.Contains(curOut, "Past Cal Rem") {
		t.Errorf("GetReminders Current window missing Past Cal Rem:\n%s", curOut)
	}
	limOut := getRemindersSOAP(t, ts, "All", "", "", 1)
	if strings.Count(limOut, "<Reminder ") != 1 {
		t.Errorf("MaxItems=1 returned %d reminders, want 1", strings.Count(limOut, "<Reminder "))
	}
	for i := range []string{
		getRemindersSOAP(t, ts, "BogusType", "", "", 0),
		getRemindersSOAP(t, ts, "All", "bad-timestamp", "", 0),
		getRemindersSOAP(t, ts, "All", "", "", -1),
		getRemindersSOAP(t, ts, "All", "", "", 999999),
	} {
		out := []string{
			getRemindersSOAP(t, ts, "BogusType", "", "", 0),
			getRemindersSOAP(t, ts, "All", "bad-timestamp", "", 0),
			getRemindersSOAP(t, ts, "All", "", "", -1),
			getRemindersSOAP(t, ts, "All", "", "", 999999),
		}[i]
		if !strings.Contains(out, "ErrorInvalidArgument") {
			t.Errorf("adversarial GetReminders #%d got:\n%s", i, out)
		}
	}
}

func TestPerformReminderActionSnoozeDismissAndConflict(t *testing.T) {
	ts, dir := seededEWS(t)
	calID, calCK, mailID := seedCalendarAndTaskReminders(t, ts, dir)
	future := time.Now().UTC().Add(3 * time.Hour).Truncate(time.Second)

	badAct := wrapRequest(`<PerformReminderAction xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `">` +
		`<ReminderItemActions><t:ReminderItemAction><t:ActionType>Dismiss</t:ActionType>` +
		`<t:ItemId Id="` + calID + `" ChangeKey="999999"/></t:ReminderItemAction></ReminderItemActions></PerformReminderAction>`)
	respBad, outBad := soapPost(t, ts, badAct, true)
	wantEq(t, "bad PerformReminderAction HTTP", respBad.StatusCode, http.StatusOK)
	if !strings.Contains(outBad, "ErrorIrresolvableConflict") {
		t.Fatalf("stale ChangeKey PerformReminderAction expected ErrorIrresolvableConflict:\n%s", outBad)
	}

	snoozeReq := wrapRequest(`<PerformReminderAction xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `">` +
		`<ReminderItemActions><t:ReminderItemAction><t:ActionType>Snooze</t:ActionType>` +
		`<t:ItemId Id="` + calID + `" ChangeKey="` + calCK + `"/>` +
		`<t:NewReminderTime>` + future.Format(time.RFC3339) + `</t:NewReminderTime>` +
		`</t:ReminderItemAction></ReminderItemActions></PerformReminderAction>`)
	respSnz, outSnz := soapPost(t, ts, snoozeReq, true)
	wantEq(t, "Snooze HTTP", respSnz.StatusCode, http.StatusOK)
	if !strings.Contains(outSnz, "NoError") {
		t.Fatalf("Snooze failed:\n%s", outSnz)
	}

	mailOut := getItemEWS(t, ts, mailID, "IdOnly")
	idResolved, mailCK := extractItemIDKey(t, mailOut)
	dismissReq := wrapRequest(`<PerformReminderAction xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `">` +
		`<ReminderItemActions><t:ReminderItemAction><t:ActionType>Dismiss</t:ActionType>` +
		`<t:ItemId Id="` + idResolved + `" ChangeKey="` + mailCK + `"/></t:ReminderItemAction></ReminderItemActions></PerformReminderAction>`)
	respDis, outDis := soapPost(t, ts, dismissReq, true)
	wantEq(t, "Dismiss HTTP", respDis.StatusCode, http.StatusOK)
	if !strings.Contains(outDis, "NoError") {
		t.Fatalf("Dismiss flagged mail failed:\n%s", outDis)
	}
	afterAll := getRemindersSOAP(t, ts, "All", "", "", 0)
	if strings.Contains(afterAll, "Flagged Inbox Mail") {
		t.Errorf("dismissed flagged mail reappeared in GetReminders:\n%s", afterAll)
	}
	curNow := getRemindersSOAP(t, ts, "Current", "", time.Now().UTC().Add(30*time.Minute).Format(time.RFC3339), 0)
	if strings.Contains(curNow, "Past Cal Rem") {
		t.Errorf("snoozed calendar reminder still appeared before future window:\n%s", curNow)
	}
}
