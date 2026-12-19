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

func TestPrivacyProxySettingsAPIAndRBAC(t *testing.T) {
	d := &fakeDir{
		authOK: true,
		uid:    1,
		roles:  []directory.AdminRole{{Role: directory.AdminSystem}},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	if getResp := doUnsubAuthed(t, ts, session, csrf, http.MethodGet, "/admin/privacy-proxy-settings", ""); getResp.StatusCode != http.StatusOK {
		t.Fatalf("GET privacy-proxy-settings = %d", getResp.StatusCode)
	}
	putResp := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/privacy-proxy-settings",
		`{"http_timeout_sec":15,"cache_ttl_sec":1200,"custom_block_domains":["tracker.example"]}`)
	assertSavedPrivacyProxy(t, putResp)
	assertInvalidPrivacyProxyPUTs(t, ts, session, csrf)
	assertDomainAdminDeniedPrivacyProxy(t)
}

func assertSavedPrivacyProxy(t *testing.T, resp *http.Response) {
	t.Helper()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT privacy-proxy-settings = %d", resp.StatusCode)
	}
	var got directory.PrivacyProxySettings
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatalf("decode saved: %v", err)
	}
	if got.HTTPTimeoutSec != 15 || got.CacheTTLSec != 1200 || len(got.CustomBlockDomains) != 1 {
		t.Fatalf("unexpected saved settings: %+v", got)
	}
}

func assertInvalidPrivacyProxyPUTs(t *testing.T, ts *httptest.Server, session, csrf string) {
	t.Helper()
	if bad := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/privacy-proxy-settings", `{"http_timeout_sec":1}`); bad.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid PUT status = %d, want 400", bad.StatusCode)
	}
	if unk := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/privacy-proxy-settings", `{"bogus":true}`); unk.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown field PUT status = %d, want 400", unk.StatusCode)
	}
}

func assertDomainAdminDeniedPrivacyProxy(t *testing.T) {
	t.Helper()
	d := &fakeDir{authOK: true, uid: 2, roles: []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}}}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	if resp := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/privacy-proxy-settings", `{"enabled":false}`); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("domain admin PUT status = %d, want 403", resp.StatusCode)
	}
}

func TestPrivacyProxySettingsUIForm(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 1, roles: []directory.AdminRole{{Role: directory.AdminSystem}}}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	form := url.Values{
		"enabled":               {"1"},
		"proxy_remote_images":   {"1"},
		"block_trackers":        {"1"},
		"block_1x1_at_fetch":    {"1"},
		"strip_tracking_params": {"1"},
		"max_image_mb":          {"4"},
		"http_timeout_sec":      {"12"},
		"cache_ttl_sec":         {"900"},
		"custom_block_domains":  {"t1.example\nt2.example"},
		"custom_allow_domains":  {"cdn.example"},
	}
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/admin/ui/limits/privacy-proxy", strings.NewReader(form.Encode()))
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
	if resp.StatusCode != http.StatusOK || d.privacyProxySettings.HTTPTimeoutSec != 12 || len(d.privacyProxySettings.CustomBlockDomains) != 2 {
		t.Fatalf("UI POST status=%d saved=%+v", resp.StatusCode, d.privacyProxySettings)
	}
}
