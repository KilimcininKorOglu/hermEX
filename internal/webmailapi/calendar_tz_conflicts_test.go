package webmailapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func setupTZConflictServer(t *testing.T) (*Server, []byte, string, string) {
	t.Helper()
	aliceDir := t.TempDir()
	roomDir := t.TempDir()
	strangerDir := t.TempDir()
	for _, dir := range []string{aliceDir, roomDir, strangerDir} {
		st, err := objectstore.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		mustClose(t, st)
	}
	roomSt, err := objectstore.OpenExisting(roomDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := roomSt.ModifyPermissions(int64(mapi.PrivateFIDCalendar), false, []objectstore.PermissionChange{
		{Op: objectstore.PermAdd, Username: "alice@hermex.test", Rights: mapi.FrightsFreeBusySimple},
	}); err != nil {
		t.Fatal(err)
	}
	mustClose(t, roomSt)
	strangerSt, err := objectstore.OpenExisting(strangerDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := strangerSt.ModifyPermissions(int64(mapi.PrivateFIDCalendar), false, []objectstore.PermissionChange{
		{Op: objectstore.PermModify, MemberID: 0, Rights: 0},
	}); err != nil {
		t.Fatal(err)
	}
	mustClose(t, strangerSt)

	secret := []byte("tz-conflict-secret")
	accs := directory.StaticAccounts{
		"alice@hermex.test":    {MailboxPath: aliceDir},
		"room@hermex.test":     {MailboxPath: roomDir},
		"stranger@hermex.test": {MailboxPath: strangerDir},
	}
	srv := NewServer(accs, accs, nil, "mail.hermex.test", secret, "", false)
	return srv, secret, aliceDir, roomDir
}

func doAuthedJSONPost(t *testing.T, srv *Server, secret []byte, email, mailbox, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	tok, err := mintToken(secret, sessionClaims{Email: email, Mailbox: mailbox, Exp: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func TestSeriesConflictsAndDeniedTarget(t *testing.T) {
	srv, secret, aliceDir, roomDir := setupTZConflictServer(t)
	// Week 3 (2026-03-30) is CEST (UTC+2): 09:00 Europe/Berlin = 07:00 UTC.
	seedBusyBlock(t, roomDir,
		time.Date(2026, 3, 30, 7, 0, 0, 0, time.UTC),
		time.Date(2026, 3, 30, 8, 0, 0, 0, time.UTC),
		mapi.BusyBusy,
	)
	rec := doAuthedJSONPost(t, srv, secret, "alice@hermex.test", aliceDir, "/api/v1/calendar/series-conflicts", `{
		"start":"2026-03-16T08:00:00Z",
		"end":"2026-03-16T09:00:00Z",
		"recurrence":"FREQ=WEEKLY;COUNT=4",
		"timezone":"Europe/Berlin",
		"targets":["room@hermex.test","stranger@hermex.test"]
	}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("series-conflicts = %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Results []seriesTargetConflictJSON `json:"results"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Results) != 2 {
		t.Fatalf("got %d results, want 2", len(out.Results))
	}
	roomRes := out.Results[0]
	if roomRes.Status != "ok" || roomRes.TotalChecked != 4 || roomRes.ConflictCount != 1 || roomRes.AcceptedCount != 3 {
		t.Fatalf("unexpected room result: %+v", roomRes)
	}
	if !strings.HasPrefix(roomRes.Conflicts[0].Start, "2026-03-30T07:00:00Z") {
		t.Fatalf("unexpected conflict start: %+v", roomRes.Conflicts[0])
	}
	if out.Results[1].Status != "denied" {
		t.Fatalf("stranger without ACL must be denied, got %+v", out.Results[1])
	}
}

func TestTimezonePreviewDetectsDSTShift(t *testing.T) {
	srv, secret, aliceDir, roomDir := setupTZConflictServer(t)
	if roomDir == "" {
		t.Fatal("expected provisioned room mailbox")
	}
	rec := doAuthedJSONPost(t, srv, secret, "alice@hermex.test", aliceDir, "/api/v1/calendar/timezone-preview", `{
		"start":"2026-03-02T14:00:00Z",
		"end":"2026-03-02T15:00:00Z",
		"recurrence":"FREQ=WEEKLY;COUNT=5",
		"timezone":"Europe/Berlin",
		"participants":["Europe/Berlin","America/New_York","Europe/Istanbul"]
	}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("timezone-preview = %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"shiftMinutes":60`) || !strings.Contains(rec.Body.String(), `"hasDstShift":true`) {
		t.Fatalf("expected March DST shift in preview: %s", rec.Body.String())
	}
}

func TestEventExDatesRoundTrip(t *testing.T) {
	e := eventJSON{
		UID:        "exdate-rt-1",
		Summary:    "Weekly With Skip",
		Start:      "2026-03-16T08:00:00Z",
		End:        "2026-03-16T09:00:00Z",
		Recurrence: "FREQ=WEEKLY;COUNT=4",
		Timezone:   "Europe/Berlin",
		ExDates:    []string{"2026-03-30T07:00:00Z"},
	}
	ics := buildICal(e, "alice@hermex.test", 0)
	if !strings.Contains(string(ics), "EXDATE;TZID=Europe/Berlin:20260330T090000") {
		t.Fatalf("expected zoned EXDATE in built iCalendar:\n%s", string(ics))
	}
	round := icalToEvent(ics, 42)
	if len(round.ExDates) != 1 || round.ExDates[0] != "2026-03-30T07:00:00Z" {
		t.Fatalf("round-tripped exDates = %+v, want [2026-03-30T07:00:00Z]", round.ExDates)
	}
}
