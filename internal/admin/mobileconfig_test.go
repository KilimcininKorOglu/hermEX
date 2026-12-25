package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func TestMobileConfigAdminRESTAndUI(t *testing.T) {
	d := &fakeDir{
		authOK: true,
		uid:    7,
		roles:  []directory.AdminRole{{Role: directory.AdminSystem}},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	assertDefaultMobileConfigPolicy(t, ts, session)
	assertUpdateMobileConfigPolicy(t, ts, session, csrf, d)

	page := wantBody(t, authedGET(t, ts, "/admin/ui/settings", session), http.StatusOK, "GET /admin/ui/settings")
	if !strings.Contains(page, `/admin/ui/mobileconfig/settings`) {
		t.Fatalf("settings page missing mobileconfig card")
	}

	assertDomainAdminDeniedMobileConfig(t)
	rec := httptest.NewRecorder()
	s := NewServer(d, fakePaths{}, nil)
	s.handleSetMobileConfigSettings(rec, httptest.NewRequest(http.MethodPut, "/admin/mobileconfig/settings", strings.NewReader("{bad")))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid JSON, got %d", rec.Code)
	}
}

func assertDefaultMobileConfigPolicy(t *testing.T, ts *httptest.Server, session string) {
	t.Helper()
	body := wantBody(t, authedGET(t, ts, "/admin/mobileconfig/settings", session), http.StatusOK, "GET settings")
	var got directory.MobileConfigSettings
	if err := json.Unmarshal([]byte(body), &got); err != nil || got.AllowUnsigned {
		t.Fatalf("unexpected default settings: %s err=%v", body, err)
	}
}

func assertUpdateMobileConfigPolicy(t *testing.T, ts *httptest.Server, session, csrf string, d *fakeDir) {
	t.Helper()
	resp := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/mobileconfig/settings", `{"allow_unsigned":true}`)
	defer func() {
		if cErr := resp.Body.Close(); cErr != nil {
			t.Errorf("close body: %v", cErr)
		}
	}()
	if resp.StatusCode != http.StatusOK || !d.mobileConfigSettings.AllowUnsigned {
		t.Fatalf("expected 200 and AllowUnsigned=true, got status=%d cfg=%+v", resp.StatusCode, d.mobileConfigSettings)
	}
}

func assertDomainAdminDeniedMobileConfig(t *testing.T) {
	t.Helper()
	domOnly := &fakeDir{
		authOK: true,
		uid:    8,
		roles:  []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}},
	}
	domTS := adminServer(t, domOnly)
	domSession, domCSRF := loginCookies(t, domTS)
	if domCSRF == "" {
		t.Fatalf("expected non-empty CSRF cookie")
	}
	domResp := authedGET(t, domTS, "/admin/mobileconfig/settings", domSession)
	defer func() {
		if cErr := domResp.Body.Close(); cErr != nil {
			t.Errorf("close body: %v", cErr)
		}
	}()
	if domResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for domain admin, got %d", domResp.StatusCode)
	}
}
