package admin

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func TestTeamOOOSettingsAPIAndRBAC(t *testing.T) {
	d := &fakeDir{
		authOK: true,
		uid:    1,
		roles:  []directory.AdminRole{{Role: directory.AdminSystem}},
		leaveRequests: map[int64]directory.LeaveRequest{
			1: {ID: 1, DomainID: 1, UserEmail: "alice@acme.test", LeaveType: "vacation", StartDate: "2026-10-01", EndDate: "2026-10-03", Status: directory.LeaveStatusPending},
		},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	getResp := doUnsubAuthed(t, ts, session, csrf, http.MethodGet, "/admin/team-ooo-settings", "")
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("GET team-ooo-settings = %d", getResp.StatusCode)
	}
	putResp := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/team-ooo-settings",
		`{"max_window_days":45,"max_members":30,"auto_enable_oof":true}`)
	assertTeamOOOSaved(t, putResp)
	badResp := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/team-ooo-settings", `{"max_window_days":2}`)
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid PUT status = %d, want 400", badResp.StatusCode)
	}
	decResp := doUnsubAuthed(t, ts, session, csrf, http.MethodPost, "/admin/leave-requests/1/decide", `{"decision":"approved","note":"OK"}`)
	if decResp.StatusCode != http.StatusOK {
		t.Fatalf("decide status = %d, want 200", decResp.StatusCode)
	}
	assertDomainAdminTeamOOOScope(t)
}

func assertTeamOOOSaved(t *testing.T, resp *http.Response) {
	t.Helper()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT status = %d", resp.StatusCode)
	}
	var got directory.TeamOOOSettings
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.MaxWindowDays != 45 || got.MaxMembers != 30 || !got.AutoEnableOOF {
		t.Fatalf("unexpected settings: %+v", got)
	}
}

func assertDomainAdminTeamOOOScope(t *testing.T) {
	t.Helper()
	d := &fakeDir{
		authOK: true,
		uid:    2,
		roles:  []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}},
		leaveRequests: map[int64]directory.LeaveRequest{
			2: {ID: 2, DomainID: 9, UserEmail: "eve@other.test", LeaveType: "vacation", StartDate: "2026-10-01", EndDate: "2026-10-02", Status: directory.LeaveStatusPending},
		},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	if r := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/team-ooo-settings", `{"enabled":false}`); r.StatusCode != http.StatusForbidden {
		t.Fatalf("domain admin PUT settings = %d, want 403", r.StatusCode)
	}
	if r := doUnsubAuthed(t, ts, session, csrf, http.MethodPost, "/admin/leave-requests/2/decide", `{"decision":"approved"}`); r.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-domain decide = %d, want 403", r.StatusCode)
	}
}

func TestTeamOOOSettingsUIForm(t *testing.T) {
	d := &fakeDir{
		authOK: true,
		uid:    1,
		roles:  []directory.AdminRole{{Role: directory.AdminSystem}},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	form := url.Values{
		"enabled":                    {"1"},
		"require_manager_approval":   {"1"},
		"auto_create_calendar_event": {"1"},
		"show_working_elsewhere":     {"1"},
		"max_window_days":            {"60"},
		"max_members":                {"40"},
		"max_leave_days":             {"30"},
	}
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/admin/ui/limits/team-ooo", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-CSRF-Token", csrf)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	req.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrf})
	resp, err := httptestClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if cErr := resp.Body.Close(); cErr != nil {
		t.Errorf("close body: %v", cErr)
	}
	if resp.StatusCode != http.StatusOK || d.teamOOOSettings.MaxWindowDays != 60 || d.teamOOOSettings.MaxMembers != 40 {
		t.Fatalf("UI POST status=%d saved=%+v", resp.StatusCode, d.teamOOOSettings)
	}
}

func httptestClient() *http.Client { return &http.Client{} }
