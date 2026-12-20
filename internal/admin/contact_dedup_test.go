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

func TestContactDedupSettingsAPIAndUIAuth(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 1, roles: []directory.AdminRole{{Role: directory.AdminSystem}}}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	assertPutContactDedupSettings(t, ts, session, csrf)
	assertUnauthContactDedupUI(t, ts.URL)
}

func assertPutContactDedupSettings(t *testing.T, ts *httptest.Server, session, csrf string) {
	t.Helper()
	putResp := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/contact-dedup-settings",
		`{"enabled":true,"allow_mail_enrichment":false,"name_similarity_threshold":0.92,"undo_retention_days":21}`)
	body, rErr := io.ReadAll(putResp.Body)
	cErr := putResp.Body.Close()
	if rErr != nil || cErr != nil || putResp.StatusCode != http.StatusOK {
		t.Fatalf("PUT settings status=%d readErr=%v closeErr=%v body=%s", putResp.StatusCode, rErr, cErr, string(body))
	}
	var saved directory.ContactDedupSettings
	if err := json.Unmarshal(body, &saved); err != nil {
		t.Fatalf("decode saved: %v", err)
	}
	if saved.AllowMailEnrichment || saved.UndoRetentionDays != 21 || saved.NameSimilarityThreshold != 0.92 {
		t.Fatalf("unexpected saved settings: %+v", saved)
	}
}

func assertUnauthContactDedupUI(t *testing.T, baseURL string) {
	t.Helper()
	noRedir := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	uiResp, err := noRedir.Get(baseURL + "/admin/ui/contact-dedup")
	if err != nil {
		t.Fatalf("GET ui: %v", err)
	}
	if cErr := uiResp.Body.Close(); cErr != nil || uiResp.StatusCode != http.StatusSeeOther || uiResp.Header.Get("Location") != "/admin/ui/login" {
		t.Fatalf("unauthenticated GET status=%d loc=%q closeErr=%v", uiResp.StatusCode, uiResp.Header.Get("Location"), cErr)
	}
	badForm := url.Values{"name_similarity_threshold": {"0.20"}, "max_mail_scan_messages": {"50"}, "undo_retention_days": {"10"}}
	formResp, err := noRedir.Post(baseURL+"/admin/ui/limits/contact-dedup", "application/x-www-form-urlencoded", strings.NewReader(badForm.Encode()))
	if err != nil {
		t.Fatalf("POST form: %v", err)
	}
	if cErr := formResp.Body.Close(); cErr != nil || formResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated POST status=%d closeErr=%v, want 401", formResp.StatusCode, cErr)
	}
}
