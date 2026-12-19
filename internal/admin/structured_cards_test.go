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

func TestStructuredCardSettingsAPIAndRBAC(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 1, roles: []directory.AdminRole{{Role: directory.AdminSystem}}}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	if resp := doUnsubAuthed(t, ts, session, csrf, http.MethodGet, "/admin/structured-card-settings", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("GET structured-card-settings = %d", resp.StatusCode)
	}
	putResp := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/structured-card-settings",
		`{"allow_microdata":false,"require_auth_pass":true,"max_cards_per_message":6,"max_html_bytes":131072}`)
	assertSavedStructuredCards(t, putResp)
	assertInvalidStructuredCardPUTs(t, ts, session, csrf)
	assertDomainAdminDeniedStructuredCards(t)
}

func assertSavedStructuredCards(t *testing.T, resp *http.Response) {
	t.Helper()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if cerr := resp.Body.Close(); cerr != nil {
		t.Errorf("close body: %v", cerr)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT structured-card-settings = %d: %s", resp.StatusCode, raw)
	}
	var got directory.StructuredCardSettings
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.AllowMicrodata || !got.RequireAuthPass || got.MaxCardsPerMessage != 6 || got.MaxHTMLBytes != 131072 {
		t.Fatalf("unexpected saved settings: %+v", got)
	}
}

func assertInvalidStructuredCardPUTs(t *testing.T, ts *httptest.Server, session, csrf string) {
	t.Helper()
	if bad := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/structured-card-settings", `{"max_cards_per_message":0}`); bad.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid PUT status = %d, want 400", bad.StatusCode)
	}
	if unk := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/structured-card-settings", `{"bogus":true}`); unk.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown field PUT status = %d, want 400", unk.StatusCode)
	}
}

func assertDomainAdminDeniedStructuredCards(t *testing.T) {
	t.Helper()
	d := &fakeDir{authOK: true, uid: 2, roles: []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}}}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	if resp := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/structured-card-settings", `{"enabled":false}`); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("domain admin PUT status = %d, want 403", resp.StatusCode)
	}
}

func TestStructuredCardSettingsUIForm(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 1, roles: []directory.AdminRole{{Role: directory.AdminSystem}}}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	form := url.Values{
		"enabled":                {"1"},
		"allow_jsonld":           {"1"},
		"allow_external_actions": {"1"},
		"max_cards_per_message":  {"5"},
		"max_html_kb":            {"256"},
	}
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/admin/ui/limits/structured-cards", strings.NewReader(form.Encode()))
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
	if resp.StatusCode != http.StatusOK || d.structuredCardSettings.MaxCardsPerMessage != 5 || d.structuredCardSettings.MaxHTMLBytes != 256<<10 {
		t.Fatalf("UI POST status=%d saved=%+v", resp.StatusCode, d.structuredCardSettings)
	}
}
