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

func TestDocumentPreviewSettingsAPIAndRBAC(t *testing.T) {
	d := &fakeDir{
		authOK: true,
		uid:    1,
		roles:  []directory.AdminRole{{Role: directory.AdminSystem}},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	getResp := doUnsubAuthed(t, ts, session, csrf, http.MethodGet, "/admin/document-preview-settings", "")
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("GET document-preview-settings = %d", getResp.StatusCode)
	}
	putResp := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/document-preview-settings",
		`{"max_code_lines":4000,"allow_code":false,"onlyoffice_enabled":true,"onlyoffice_url":"https://docs.example.test","onlyoffice_jwt_secret":"super-secret-jwt"}`)
	assertSavedDocPreview(t, putResp, true)

	// Omitting the secret on a subsequent update must preserve it.
	keepResp := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/document-preview-settings",
		`{"max_code_lines":3500}`)
	assertSavedDocPreview(t, keepResp, true)

	clearResp := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/document-preview-settings",
		`{"onlyoffice_enabled":false,"clear_onlyoffice_jwt_secret":true}`)
	assertSavedDocPreview(t, clearResp, false)

	assertInvalidDocPreviewPUTs(t, ts, session, csrf)
	assertDomainAdminDeniedDocPreview(t)
}

func assertSavedDocPreview(t *testing.T, resp *http.Response, wantSecretSet bool) {
	t.Helper()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if cerr := resp.Body.Close(); cerr != nil {
		t.Errorf("close body: %v", cerr)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT document-preview-settings = %d: %s", resp.StatusCode, raw)
	}
	if strings.Contains(string(raw), "super-secret-jwt") {
		t.Fatalf("secret leaked in response: %s", raw)
	}
	var got directory.DocumentPreviewSettings
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("decode saved: %v", err)
	}
	if got.OnlyOfficeJWTSecretSet != wantSecretSet {
		t.Fatalf("onlyoffice_jwt_secret_set = %t, want %t", got.OnlyOfficeJWTSecretSet, wantSecretSet)
	}
}

func assertInvalidDocPreviewPUTs(t *testing.T, ts *httptest.Server, session, csrf string) {
	t.Helper()
	if bad := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/document-preview-settings", `{"max_code_lines":10}`); bad.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid max_code_lines PUT = %d, want 400", bad.StatusCode)
	}
	if noURL := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/document-preview-settings", `{"onlyoffice_enabled":true,"onlyoffice_url":""}`); noURL.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing onlyoffice_url PUT = %d, want 400", noURL.StatusCode)
	}
	if unk := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/document-preview-settings", `{"bogus":true}`); unk.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown field PUT = %d, want 400", unk.StatusCode)
	}
}

func assertDomainAdminDeniedDocPreview(t *testing.T) {
	t.Helper()
	d := &fakeDir{authOK: true, uid: 2, roles: []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}}}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	if resp := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/document-preview-settings", `{"enabled":false}`); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("domain admin PUT status = %d, want 403", resp.StatusCode)
	}
}

func TestDocumentPreviewSettingsUIForm(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 1, roles: []directory.AdminRole{{Role: directory.AdminSystem}}}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	body := postDocPreviewUIForm(t, ts, session, csrf, url.Values{
		"enabled":                {"1"},
		"allow_pdf":              {"1"},
		"allow_office":           {"1"},
		"allow_eml":              {"1"},
		"allow_calendar_contact": {"1"},
		"allow_code":             {"1"},
		"allow_images":           {"1"},
		"max_file_mb":            {"12"},
		"max_code_lines":         {"3000"},
		"onlyoffice_enabled":     {"1"},
		"onlyoffice_url":         {"https://docs.example.test"},
		"onlyoffice_jwt_secret":  {"ui-secret-value"},
	})
	if strings.Contains(body, "ui-secret-value") || d.docPreviewSettings.MaxCodeLines != 3000 || !d.docPreviewSettings.OnlyOfficeJWTSecretSet {
		t.Fatalf("unexpected UI save state: %+v", d.docPreviewSettings)
	}
	if d.docPreviewSettings.MaxFileBytes != 12<<20 {
		t.Fatalf("max_file_bytes = %d, want %d", d.docPreviewSettings.MaxFileBytes, 12<<20)
	}

	assertDocPreviewUIKeepAndClearSecret(t, ts, session, csrf, d)
}

func assertDocPreviewUIKeepAndClearSecret(t *testing.T, ts *httptest.Server, session, csrf string, d *fakeDir) {
	t.Helper()
	body := postDocPreviewUIForm(t, ts, session, csrf, url.Values{
		"enabled":        {"1"},
		"max_file_mb":    {"12"},
		"max_code_lines": {"3000"},
	})
	if body == "" || strings.Contains(body, "ui-secret-value") || !d.docPreviewSettings.OnlyOfficeJWTSecretSet {
		t.Fatal("blank secret input cleared stored JWT secret or leaked it")
	}

	body = postDocPreviewUIForm(t, ts, session, csrf, url.Values{
		"enabled":                     {"1"},
		"max_file_mb":                 {"12"},
		"max_code_lines":              {"3000"},
		"clear_onlyoffice_jwt_secret": {"1"},
	})
	if body == "" || strings.Contains(body, "ui-secret-value") || d.docPreviewSettings.OnlyOfficeJWTSecretSet {
		t.Fatal("clear checkbox did not clear stored JWT secret")
	}
}

func postDocPreviewUIForm(t *testing.T, ts *httptest.Server, session, csrf string, form url.Values) string {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/admin/ui/limits/document-preview", strings.NewReader(form.Encode()))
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
	raw, readErr := io.ReadAll(resp.Body)
	if cerr := resp.Body.Close(); cerr != nil {
		t.Errorf("close body: %v", cerr)
	}
	if readErr != nil {
		t.Fatal(readErr)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("UI POST status = %d: %s", resp.StatusCode, raw)
	}
	return string(raw)
}
