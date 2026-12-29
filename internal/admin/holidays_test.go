package admin

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/holidays"
)

func TestAdminHolidayPacksAuthAndLifecycle(t *testing.T) {
	srvSys, d, _, sysTok := setupFineGrainedServer(t, directory.Permission{Name: directory.PermSystemAdmin})
	domID, err := d.CreateDomain("hol.test", "/tmp/hol.test")
	mustNoErr(t, err, "CreateDomain")

	// System admin lists built-in packs and refuses deleting a built-in pack.
	rec := adminAPICall(srvSys, sysTok, http.MethodGet, "/admin/holiday-packs", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"TR"`) {
		t.Fatalf("GET /admin/holiday-packs = %d %s", rec.Code, rec.Body.String())
	}
	delBI := adminAPICall(srvSys, sysTok, http.MethodDelete, "/admin/holiday-packs/TR", nil)
	if delBI.Code != http.StatusBadRequest {
		t.Fatalf("DELETE builtin = %d, want 400", delBI.Code)
	}

	// Lowest-privileged audit reader cannot import or delete custom packs.
	srvAud, _, _, audTok := setupFineGrainedServer(t, directory.Permission{Name: directory.PermAuditReader})
	sampleICS := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:c1@t\r\nDTSTART;VALUE=DATE:20260707\r\nDTEND;VALUE=DATE:20260708\r\nSUMMARY:Custom\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	impPayload := map[string]any{"code": "ZZ-ADM", "name": "Custom Admin", "ics": sampleICS}
	denyImp := adminAPICall(srvAud, audTok, http.MethodPost, "/admin/holiday-packs/import", impPayload)
	if denyImp.Code != http.StatusForbidden {
		t.Fatalf("non-admin import = %d, want 403", denyImp.Code)
	}

	assertAdminHolidayCRUDAndCSRF(t, srvSys, d, sysTok, domID, impPayload)
}

func assertAdminHolidayCRUDAndCSRF(t *testing.T, srvSys *Server, d *fakeDir, sysTok string, domID int64, impPayload map[string]any) {
	t.Helper()
	imp := adminAPICall(srvSys, sysTok, http.MethodPost, "/admin/holiday-packs/import", impPayload)
	if imp.Code != http.StatusOK {
		t.Fatalf("import = %d %s", imp.Code, imp.Body.String())
	}
	exp := adminAPICall(srvSys, sysTok, http.MethodGet, "/admin/holiday-packs/ZZ-ADM/ics", nil)
	if exp.Code != http.StatusOK || !strings.Contains(exp.Body.String(), "TRANSP:TRANSPARENT") {
		t.Fatalf("export = %d %s", exp.Code, exp.Body.String())
	}
	setDom := adminAPICall(srvSys, sysTok, http.MethodPut, "/admin/domains/"+itoa64(domID)+"/holiday-packs", map[string]any{"codes": []string{"TR", "ZZ-ADM"}})
	if setDom.Code != http.StatusOK {
		t.Fatalf("set domain defaults = %d %s", setDom.Code, setDom.Body.String())
	}
	var domResp struct {
		Packs []directory.DomainHolidayPack `json:"packs"`
	}
	if err := json.Unmarshal(setDom.Body.Bytes(), &domResp); err != nil || len(domResp.Packs) != 2 {
		t.Fatalf("decode domain defaults = (%+v, %v)", domResp, err)
	}
	delCustom := adminAPICall(srvSys, sysTok, http.MethodDelete, "/admin/holiday-packs/ZZ-ADM", nil)
	if delCustom.Code != http.StatusOK {
		t.Fatalf("delete custom = %d %s", delCustom.Code, delCustom.Body.String())
	}
	if _, found, err := d.GetHolidayPack("ZZ-ADM"); err != nil || found {
		t.Fatalf("ZZ-ADM should be gone: (%v, %v)", found, err)
	}
	assertAdminHolidayValidationAndCSRF(t, srvSys, d, sysTok)
}

func assertAdminHolidayValidationAndCSRF(t *testing.T, srvSys *Server, d *fakeDir, sysTok string) {
	t.Helper()
	badCode := adminAPICall(srvSys, sysTok, http.MethodGet, "/admin/holiday-packs/"+strings.Repeat("x", 20)+"/ics", nil)
	if badCode.Code != http.StatusBadRequest {
		t.Fatalf("oversized pack code = %d, want 400", badCode.Code)
	}
	if tr, found, err := d.GetHolidayPack("TR"); err != nil || !found || tr.Source != holidays.SourceBuiltin {
		t.Fatalf("TR builtin metadata = (%+v, %v, %v)", tr, found, err)
	}
	ts := adminServer(t, &fakeDir{authOK: true, uid: 1, roles: []directory.AdminRole{{Role: directory.AdminSystem}}})
	session, csrfTok := loginCookies(t, ts)
	if csrfTok == "" {
		t.Fatal("expected csrf cookie from login")
	}
	req := newRequest(t, http.MethodPost, ts.URL+"/admin/ui/limits/holiday-packs/TR/toggle", strings.NewReader("enabled=0"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	resp, err := noRedirectClient().Do(req)
	mustNoErr(t, err, "missing csrf POST")
	defer closeBody(t, resp.Body)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("UI toggle without CSRF = %d, want 403", resp.StatusCode)
	}
}
