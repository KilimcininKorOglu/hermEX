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

func TestRecurringMailSettingsAPIAndRBAC(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 1, roles: []directory.AdminRole{{Role: directory.AdminSystem}},
		recurringMailRules: []directory.RecurringMailRule{{ID: "rr-1", UserEmail: "alice@acme.test", Name: "Weekly"}},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	if resp := doUnsubAuthed(t, ts, session, csrf, http.MethodGet, "/admin/recurring-mail-settings", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("GET recurring-mail-settings = %d", resp.StatusCode)
	}
	putResp := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/recurring-mail-settings",
		`{"max_rules_per_user":30,"min_interval_minutes":60,"allow_external":false}`)
	assertSavedRecurringMail(t, putResp)
	if listResp := doUnsubAuthed(t, ts, session, csrf, http.MethodGet, "/admin/recurring-mail/rules", ""); listResp.StatusCode != http.StatusOK {
		t.Fatalf("GET recurring-mail/rules = %d", listResp.StatusCode)
	}
	assertInvalidRecurringMailPUTs(t, ts, session, csrf)
	assertDomainAdminDeniedRecurringMail(t)
}

func assertSavedRecurringMail(t *testing.T, resp *http.Response) {
	t.Helper()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if cerr := resp.Body.Close(); cerr != nil {
		t.Errorf("close body: %v", cerr)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT recurring-mail-settings = %d: %s", resp.StatusCode, raw)
	}
	var got directory.RecurringMailSettings
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.MaxRulesPerUser != 30 || got.MinIntervalMinutes != 60 || got.AllowExternal {
		t.Fatalf("unexpected saved settings: %+v", got)
	}
}

func assertInvalidRecurringMailPUTs(t *testing.T, ts *httptest.Server, session, csrf string) {
	t.Helper()
	if bad := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/recurring-mail-settings", `{"min_interval_minutes":0}`); bad.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid PUT status = %d, want 400", bad.StatusCode)
	}
	if unk := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/recurring-mail-settings", `{"bogus":true}`); unk.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown field PUT status = %d, want 400", unk.StatusCode)
	}
}

func assertDomainAdminDeniedRecurringMail(t *testing.T) {
	t.Helper()
	d := &fakeDir{authOK: true, uid: 2, roles: []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}}}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	if resp := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/recurring-mail-settings", `{"enabled":false}`); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("domain admin PUT status = %d, want 403", resp.StatusCode)
	}
}

func TestRecurringMailSettingsUIForm(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 1, roles: []directory.AdminRole{{Role: directory.AdminSystem}}}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	form := url.Values{
		"enabled":                          {"1"},
		"max_rules_per_user":               {"20"},
		"min_interval_minutes":             {"30"},
		"max_recipients_per_rule":          {"50"},
		"default_approval_timeout_minutes": {"720"},
	}
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/admin/ui/limits/recurring-mail", strings.NewReader(form.Encode()))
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
	if resp.StatusCode != http.StatusOK || d.recurringMailSettings.MinIntervalMinutes != 30 || d.recurringMailSettings.MaxRulesPerUser != 20 {
		t.Fatalf("UI POST status=%d saved=%+v", resp.StatusCode, d.recurringMailSettings)
	}
}
