package admin

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func TestMeetingPollSettingsAPIAndRBAC(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 1, roles: []directory.AdminRole{{Role: directory.AdminSystem}},
		meetingPolls: []directory.MeetingPoll{{ID: "mp-1", OrganizerEmail: "alice@acme.test", Title: "Sync"}},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	if resp := doUnsubAuthed(t, ts, session, csrf, http.MethodGet, "/admin/meeting-poll-settings", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("GET meeting-poll-settings = %d", resp.StatusCode)
	}
	putResp := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/meeting-poll-settings",
		`{"allow_external_voters":false,"max_slots_per_poll":10,"default_expiry_days":7}`)
	assertSavedMeetingPolls(t, putResp)
	if listResp := doUnsubAuthed(t, ts, session, csrf, http.MethodGet, "/admin/meeting-polls", ""); listResp.StatusCode != http.StatusOK {
		t.Fatalf("GET meeting-polls = %d", listResp.StatusCode)
	}
	assertInvalidMeetingPollPUTs(t, ts, session, csrf)
	assertDomainAdminDeniedMeetingPolls(t)
}

func assertSavedMeetingPolls(t *testing.T, resp *http.Response) {
	t.Helper()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if cerr := resp.Body.Close(); cerr != nil {
		t.Errorf("close body: %v", cerr)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT meeting-poll-settings = %d: %s", resp.StatusCode, raw)
	}
	var got directory.MeetingPollSettings
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.AllowExternalVoters || got.MaxSlotsPerPoll != 10 || got.DefaultExpiryDays != 7 {
		t.Fatalf("unexpected saved settings: %+v", got)
	}
}

func assertInvalidMeetingPollPUTs(t *testing.T, ts *httptest.Server, session, csrf string) {
	t.Helper()
	if bad := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/meeting-poll-settings", `{"max_slots_per_poll":1}`); bad.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid PUT status = %d, want 400", bad.StatusCode)
	}
	if unk := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/meeting-poll-settings", `{"bogus":true}`); unk.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown field PUT status = %d, want 400", unk.StatusCode)
	}
}

func assertDomainAdminDeniedMeetingPolls(t *testing.T) {
	t.Helper()
	d := &fakeDir{authOK: true, uid: 2, roles: []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}}}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	if resp := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/meeting-poll-settings", `{"enabled":false}`); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("domain admin PUT status = %d, want 403", resp.StatusCode)
	}
}

func TestMeetingPollSettingsUIForm(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 1, roles: []directory.AdminRole{{Role: directory.AdminSystem}}}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	form := url.Values{
		"enabled":                   {"1"},
		"allow_calendar_holds":      {"1"},
		"allow_auto_schedule":       {"1"},
		"max_active_polls_per_user": {"30"},
		"max_slots_per_poll":        {"12"},
		"max_participants_per_poll": {"40"},
		"default_expiry_days":       {"10"},
	}
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/admin/ui/limits/meeting-polls", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-CSRF-Token", csrf)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	req.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrf})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if cerr := resp.Body.Close(); cerr != nil {
		t.Errorf("close body: %v", cerr)
	}
	if resp.StatusCode != http.StatusOK || d.meetingPollSettings.MaxSlotsPerPoll != 12 || d.meetingPollSettings.DefaultExpiryDays != 10 {
		t.Fatalf("UI POST status=%d saved=%+v", resp.StatusCode, d.meetingPollSettings)
	}
}
