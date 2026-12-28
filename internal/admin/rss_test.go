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

func TestRSSSettingsAPIAndRBAC(t *testing.T) {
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

	getResp := doUnsubAuthed(t, ts, session, csrf, http.MethodGet, "/admin/rss-settings", "")
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("GET rss-settings = %d", getResp.StatusCode)
	}
	putResp := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/rss-settings",
		`{"enabled":false,"http_timeout_sec":15,"max_feeds_per_user":15,"max_items_per_feed":40}`)
	assertSavedRSS(t, putResp)
	assertInvalidRSSPUTs(t, ts, session, csrf)
	assertDomainAdminDeniedRSS(t)
}

func assertSavedRSS(t *testing.T, putResp *http.Response) {
	t.Helper()
	if putResp.StatusCode != http.StatusOK {
		t.Fatalf("PUT rss-settings = %d", putResp.StatusCode)
	}
	var got directory.RSSSettings
	if err := json.NewDecoder(putResp.Body).Decode(&got); err != nil {
		t.Fatalf("decode saved settings: %v", err)
	}
	if got.Enabled || got.HTTPTimeoutSec != 15 || got.MaxFeedsPerUser != 15 || got.MaxItemsPerFeed != 40 {
		t.Fatalf("unexpected saved settings: %+v", got)
	}
}

func assertInvalidRSSPUTs(t *testing.T, ts *httptest.Server, session, csrf string) {
	t.Helper()
	badResp := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/rss-settings", `{"http_timeout_sec":1}`)
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid PUT status = %d, want 400", badResp.StatusCode)
	}
	unknownResp := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/rss-settings", `{"bogus":true}`)
	if unknownResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown field PUT status = %d, want 400", unknownResp.StatusCode)
	}
}

func assertDomainAdminDeniedRSS(t *testing.T) {
	t.Helper()
	d := &fakeDir{
		authOK: true,
		uid:    2,
		roles:  []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	resp := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/rss-settings", `{"enabled":false}`)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("domain admin PUT status = %d, want 403", resp.StatusCode)
	}
}

func TestRSSSettingsUIForm(t *testing.T) {
	d := &fakeDir{
		authOK: true,
		uid:    1,
		roles:  []directory.AdminRole{{Role: directory.AdminSystem}},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	form := url.Values{
		"enabled":             {"1"},
		"http_timeout_sec":    {"12"},
		"min_refresh_sec":     {"180"},
		"default_refresh_sec": {"1800"},
		"max_feed_bytes":      {"2097152"},
		"max_feeds_per_user":  {"10"},
		"max_items_per_feed":  {"30"},
	}
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/admin/ui/limits/rss", strings.NewReader(form.Encode()))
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
	if d.rssSettings.HTTPTimeoutSec != 12 || d.rssSettings.MaxFeedsPerUser != 10 || d.rssSettings.MaxItemsPerFeed != 30 {
		t.Fatalf("UI save did not persist settings: %+v", d.rssSettings)
	}
}
