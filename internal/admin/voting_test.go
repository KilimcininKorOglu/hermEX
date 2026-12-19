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

func TestVotingButtonSettingsAPIAndRBAC(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 1, roles: []directory.AdminRole{{Role: directory.AdminSystem}},
		votingMessages: []directory.VotingMessage{{ID: "vm_1", OrganizerEmail: "alice@acme.test", Subject: "Budget"}},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	if resp := doUnsubAuthed(t, ts, session, csrf, http.MethodGet, "/admin/voting-button-settings", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("GET voting-button-settings = %d", resp.StatusCode)
	}
	putResp := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/voting-button-settings",
		`{"allow_external_tnef":true,"max_options":8,"max_comment_length":300}`)
	assertSavedVotingButtons(t, putResp)
	if listResp := doUnsubAuthed(t, ts, session, csrf, http.MethodGet, "/admin/voting-messages?organizer=alice@acme.test&limit=10", ""); listResp.StatusCode != http.StatusOK {
		t.Fatalf("GET voting-messages = %d", listResp.StatusCode)
	}
	assertInvalidVotingButtonPUTs(t, ts, session, csrf)
	assertDomainAdminDeniedVotingButtons(t)
}

func assertSavedVotingButtons(t *testing.T, resp *http.Response) {
	t.Helper()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if cerr := resp.Body.Close(); cerr != nil {
		t.Errorf("close body: %v", cerr)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT voting-button-settings = %d: %s", resp.StatusCode, raw)
	}
	var got directory.VotingButtonSettings
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if !got.AllowExternalTNEF || got.MaxOptions != 8 || got.MaxCommentLength != 300 {
		t.Fatalf("unexpected saved settings: %+v", got)
	}
}

func assertInvalidVotingButtonPUTs(t *testing.T, ts *httptest.Server, session, csrf string) {
	t.Helper()
	if bad := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/voting-button-settings", `{"max_options":1}`); bad.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid PUT status = %d, want 400", bad.StatusCode)
	}
	if unk := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/voting-button-settings", `{"bogus":true}`); unk.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown field PUT status = %d, want 400", unk.StatusCode)
	}
}

func assertDomainAdminDeniedVotingButtons(t *testing.T) {
	t.Helper()
	d := &fakeDir{authOK: true, uid: 2, roles: []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}}}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	if resp := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/voting-button-settings", `{"enabled":false}`); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("domain admin PUT status = %d, want 403", resp.StatusCode)
	}
}

func TestVotingButtonSettingsUIForm(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 1, roles: []directory.AdminRole{{Role: directory.AdminSystem}}}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	form := url.Values{
		"enabled":                {"1"},
		"allow_custom_options":   {"1"},
		"allow_external_tnef":    {"1"},
		"allow_response_comment": {"1"},
		"max_options":            {"7"},
		"max_option_length":      {"35"},
		"max_comment_length":     {"400"},
	}
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/admin/ui/limits/voting-buttons", strings.NewReader(form.Encode()))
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
	if resp.StatusCode != http.StatusOK || !d.votingButtonSettings.AllowExternalTNEF || d.votingButtonSettings.MaxOptions != 7 {
		t.Fatalf("UI POST status=%d settings=%+v", resp.StatusCode, d.votingButtonSettings)
	}
}
