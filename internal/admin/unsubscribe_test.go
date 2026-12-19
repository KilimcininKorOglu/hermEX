package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func TestUnsubscribeSettingsAPIAndRBAC(t *testing.T) {
	d := &fakeDir{
		authOK: true,
		uid:    1,
		roles:  []directory.AdminRole{{Role: directory.AdminSystem}},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	if session == "" || csrf == "" {
		t.Fatal("missing session or csrf cookie")
	}

	getResp := doUnsubAuthed(t, ts, session, csrf, http.MethodGet, "/admin/unsubscribe-settings", "")
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("GET unsubscribe-settings = %d", getResp.StatusCode)
	}

	putResp := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/unsubscribe-settings",
		`{"enabled":true,"require_dkim":false,"http_timeout_sec":12,"max_scan_messages":2500}`)
	assertSavedUnsubscribe(t, putResp)
	assertInvalidUnsubscribePUTs(t, ts, session, csrf)
	assertDomainAdminDeniedUnsubscribe(t)
}

func assertSavedUnsubscribe(t *testing.T, putResp *http.Response) {
	t.Helper()
	if putResp.StatusCode != http.StatusOK {
		t.Fatalf("PUT unsubscribe-settings = %d", putResp.StatusCode)
	}
	var got directory.UnsubscribeSettings
	if err := json.NewDecoder(putResp.Body).Decode(&got); err != nil {
		t.Fatalf("decode saved settings: %v", err)
	}
	if got.RequireDKIM || got.HTTPTimeoutSec != 12 || got.MaxScanMessages != 2500 {
		t.Fatalf("unexpected saved settings: %+v", got)
	}
}

func assertInvalidUnsubscribePUTs(t *testing.T, ts *httptest.Server, session, csrf string) {
	t.Helper()
	badResp := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/unsubscribe-settings", `{"http_timeout_sec":1}`)
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid PUT status = %d, want 400", badResp.StatusCode)
	}
	unknownResp := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/unsubscribe-settings", `{"bogus":true}`)
	if unknownResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown field PUT status = %d, want 400", unknownResp.StatusCode)
	}
}

func assertDomainAdminDeniedUnsubscribe(t *testing.T) {
	t.Helper()
	d := &fakeDir{
		authOK: true,
		uid:    2,
		roles:  []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	if session == "" || csrf == "" {
		t.Fatal("missing session or csrf cookie")
	}
	resp := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/unsubscribe-settings", `{"enabled":false}`)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("domain admin PUT status = %d, want 403", resp.StatusCode)
	}
}

func TestUnsubscribeSettingsUIForm(t *testing.T) {
	d := &fakeDir{
		authOK: true,
		uid:    1,
		roles:  []directory.AdminRole{{Role: directory.AdminSystem}},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	form := url.Values{
		"enabled":              {"1"},
		"allow_one_click_http": {"1"},
		"allow_mailto":         {"1"},
		"require_dkim":         {"1"},
		"http_timeout_sec":     {"14"},
		"max_scan_messages":    {"3000"},
	}
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/admin/ui/limits/unsubscribe", strings.NewReader(form.Encode()))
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
	if err := resp.Body.Close(); err != nil {
		t.Errorf("close body: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("UI POST status = %d, want 200", resp.StatusCode)
	}
	if d.unsubscribeSettings.HTTPTimeoutSec != 14 || d.unsubscribeSettings.MaxScanMessages != 3000 {
		t.Fatalf("UI save did not persist settings: %+v", d.unsubscribeSettings)
	}
}

func doUnsubAuthed(t *testing.T, ts *httptest.Server, session, csrf, method, path, body string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if method != http.MethodGet {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	req.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrf})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cerr := resp.Body.Close(); cerr != nil {
			t.Errorf("close response body: %v", cerr)
		}
	})
	return resp
}
