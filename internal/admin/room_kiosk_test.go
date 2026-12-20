package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"hermex/internal/directory"
)

func kioskAdminJSONReq(t *testing.T, ts *httptest.Server, session, csrf, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode: %v", err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cookie", sessionCookie+"="+session+"; "+csrfCookie+"="+csrf)
	req.Header.Set("X-CSRF-Token", csrf)
	rec := httptest.NewRecorder()
	ts.Config.Handler.ServeHTTP(rec, req)
	return rec
}

func assertAdminKioskPolicyAndCatalog(t *testing.T, ts *httptest.Server, session, csrf string) {
	t.Helper()
	rec := kioskAdminJSONReq(t, ts, session, csrf, http.MethodPut, "/admin/room-kiosk-settings", map[string]any{"default_auto_release_min": 20})
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT settings = %d body=%s", rec.Code, rec.Body.String())
	}
	bad := kioskAdminJSONReq(t, ts, session, csrf, http.MethodPut, "/admin/room-kiosk-settings", map[string]any{"default_auto_release_min": 0})
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("bad settings = %d, want 400", bad.Code)
	}
	cat := kioskAdminJSONReq(t, ts, session, csrf, http.MethodPost, "/admin/catering-items", map[string]any{"name": "Espresso", "category": "beverage", "unit": "cup", "active": true})
	if cat.Code != http.StatusOK {
		t.Fatalf("create catering = %d body=%s", cat.Code, cat.Body.String())
	}
}

func TestRoomKioskAdminAPIAndTokenRotation(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 1, roles: []directory.AdminRole{{Role: directory.AdminSystem}}}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	if csrf == "" {
		t.Fatal("expected CSRF cookie")
	}
	assertAdminKioskPolicyAndCatalog(t, ts, session, csrf)

	put := kioskAdminJSONReq(t, ts, session, csrf, http.MethodPut, "/admin/room-kiosks/boardroom@hermex.test", map[string]any{
		"slug":               "boardroom",
		"kiosk_enabled":      true,
		"pin":                "2468",
		"built_in_amenities": []string{"tv", "whiteboard"},
		"linked_equipment":   []string{"projector-1@hermex.test"},
	})
	if put.Code != http.StatusOK {
		t.Fatalf("PUT room kiosk = %d body=%s", put.Code, put.Body.String())
	}
	var cfg directory.RoomKioskConfig
	if err := json.Unmarshal(put.Body.Bytes(), &cfg); err != nil {
		t.Fatalf("decode cfg: %v", err)
	}
	if !cfg.HasPIN || len(cfg.KioskToken) != 64 {
		t.Fatalf("unexpected cfg: %+v", cfg)
	}
	rot := kioskAdminJSONReq(t, ts, session, csrf, http.MethodPost, "/admin/room-kiosks/boardroom@hermex.test/rotate-token", nil)
	if rot.Code != http.StatusOK {
		t.Fatalf("rotate token = %d body=%s", rot.Code, rot.Body.String())
	}
	var rotBody map[string]string
	if err := json.Unmarshal(rot.Body.Bytes(), &rotBody); err != nil {
		t.Fatalf("decode rot: %v", err)
	}
	if rotBody["kiosk_token"] == cfg.KioskToken {
		t.Fatal("expected rotated token to differ")
	}
}

func TestRoomKioskSettingsUIRequiresSystemAdmin(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 7, perms: []directory.Permission{{Name: directory.PermDomainAdmin, Params: "*"}}}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	wantStatus(t, htmxPOST(t, ts, "/admin/ui/limits/room-kiosk", session, csrf, url.Values{
		"enabled": {"1"}, "default_checkin_open_min": {"10"}, "default_auto_release_min": {"15"}, "default_book_now_max_min": {"60"},
	}), http.StatusForbidden, "domain admin rejected on room kiosk limits")
}
