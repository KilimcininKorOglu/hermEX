package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"hermex/internal/directory"
)

func TestMaskedEmailSettingsAPIAndRBAC(t *testing.T) {
	d := &fakeDir{
		authOK: true,
		uid:    1,
		roles:  []directory.AdminRole{{Role: directory.AdminSystem}},
		maskedEmails: map[string]directory.MaskedEmail{
			"me-1": {ID: "me-1", Username: "alice@a.test", DomainID: 1, Email: "amber.1@a.test", State: directory.MaskedEmailStateEnabled},
			"me-2": {ID: "me-2", Username: "bob@b.test", DomainID: 2, Email: "pine.2@b.test", State: directory.MaskedEmailStateEnabled},
		},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	if resp := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/masked-email-settings", `{"max_per_user":0}`); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid PUT status = %d, want 400", resp.StatusCode)
	}
	putResp := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/masked-email-settings", `{"max_per_user":75,"default_format":"alnum"}`)
	assertSavedMaskedEmailSettings(t, putResp)
	assertAdminMaskedStateRBAC(t, ts, session, csrf, d.maskedEmails)
}

func assertSavedMaskedEmailSettings(t *testing.T, resp *http.Response) {
	t.Helper()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("sys PUT status = %d", resp.StatusCode)
	}
	var got directory.MaskedEmailSettings
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatalf("decode settings: %v", err)
	}
	if got.MaxPerUser != 75 || got.DefaultFormat != directory.MaskedEmailFormatAlnum {
		t.Fatalf("unexpected saved settings: %+v", got)
	}
}

func assertAdminMaskedStateRBAC(t *testing.T, ts *httptest.Server, sysSess, sysCSRF string, items map[string]directory.MaskedEmail) {
	t.Helper()
	if resp := doUnsubAuthed(t, ts, sysSess, sysCSRF, http.MethodPut, "/admin/masked-emails/me-1/state", `{"state":"disabled"}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("sys state PUT status = %d", resp.StatusCode)
	}
	if resp := doUnsubAuthed(t, ts, sysSess, sysCSRF, http.MethodPut, "/admin/masked-emails/me-1/state", `{"state":"deleted"}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("sys delete state PUT status = %d", resp.StatusCode)
	}
	if resp := doUnsubAuthed(t, ts, sysSess, sysCSRF, http.MethodPut, "/admin/masked-emails/me-1/state", `{"state":"enabled"}`); resp.StatusCode != http.StatusConflict {
		t.Fatalf("revive tombstone PUT status = %d, want 409", resp.StatusCode)
	}
	domDir := &fakeDir{
		authOK:       true,
		uid:          2,
		roles:        []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}},
		maskedEmails: items,
	}
	domTS := adminServer(t, domDir)
	domSess, domCSRF := loginCookies(t, domTS)
	if resp := doUnsubAuthed(t, domTS, domSess, domCSRF, http.MethodPut, "/admin/masked-email-settings", `{"max_per_user":50}`); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("domain admin settings PUT status = %d, want 403", resp.StatusCode)
	}
	if resp := doUnsubAuthed(t, domTS, domSess, domCSRF, http.MethodPut, "/admin/masked-emails/me-2/state", `{"state":"disabled"}`); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-domain state PUT status = %d, want 403", resp.StatusCode)
	}
}
