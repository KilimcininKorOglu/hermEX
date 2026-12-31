package admin

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func TestAdminIRMRESTAndAuthorization(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}}}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	unauth := authedGET(t, ts, "/admin/irm-settings", "bad-cookie")
	wantStatus(t, unauth, http.StatusUnauthorized, "unauth GET irm-settings")

	resp := authedPUT(t, ts, "/admin/irm-settings", session, csrf, `{"enabled":true}`)
	body := wantBody(t, resp, http.StatusOK, "enable IRM")
	if !strings.Contains(body, `"enabled":true`) {
		t.Fatalf("PUT irm-settings body = %s", body)
	}

	cResp := authedPOST(t, ts, "/admin/irm-templates", session, csrf,
		`{"name":"DoNotForward","description":"Internal","reply_allowed":true,"forward_allowed":false,"content_expiry_days":14,"enabled":true}`)
	if ct := cResp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("create IRM template Content-Type = %q, want application/json", ct)
	}
	cBody := wantBody(t, cResp, http.StatusCreated, "create IRM template")
	var created directory.IRMTemplate
	if err := json.Unmarshal([]byte(cBody), &created); err != nil {
		t.Fatalf("decode created template: %v", err)
	}
	if created.ID <= 0 || created.TemplateUUID == "" || created.Name != "DoNotForward" {
		t.Fatalf("unexpected created template: %+v", created)
	}

	uResp := authedPUT(t, ts, "/admin/irm-templates/"+strconv.FormatInt(created.ID, 10), session, csrf,
		`{"name":"DoNotForward","description":"Updated","print_allowed":true,"enabled":true}`)
	uBody := wantBody(t, uResp, http.StatusOK, "update IRM template")
	if !strings.Contains(uBody, `"print_allowed":true`) {
		t.Fatalf("update response = %s", uBody)
	}

	delResp := authedDELETE(t, ts, "/admin/irm-templates/"+strconv.FormatInt(created.ID, 10), session, csrf, "")
	wantStatus(t, delResp, http.StatusNoContent, "delete IRM template")

	domDir := &fakeDir{authOK: true, uid: 8, roles: []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}}}
	domTS := adminServer(t, domDir)
	domSess, domCSRF := loginCookies(t, domTS)
	forbGet := authedGET(t, domTS, "/admin/irm-settings", domSess)
	wantStatus(t, forbGet, http.StatusForbidden, "domain admin GET irm-settings")
	forbPut := authedPUT(t, domTS, "/admin/irm-settings", domSess, domCSRF, `{"enabled":true}`)
	wantStatus(t, forbPut, http.StatusForbidden, "domain admin PUT irm-settings")
}

func TestUIIRMSettingsAndTemplatePanel(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}}}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	page := authedGET(t, ts, "/admin/ui/settings", session)
	pageBody := wantBody(t, page, http.StatusOK, "settings page with IRM")
	if !strings.Contains(pageBody, `/admin/ui/irm/settings`) {
		t.Fatal("settings page missing IRM settings form")
	}

	saveResp := htmxPOST(t, ts, "/admin/ui/irm/settings", session, csrf, url.Values{"irm_enabled": {"1"}})
	saveBody := wantBody(t, saveResp, http.StatusOK, "UI save IRM enabled")
	if !strings.Contains(saveBody, "checked") {
		t.Fatalf("IRM enabled checkbox not checked in panel: %s", saveBody)
	}

	createResp := htmxPOST(t, ts, "/admin/ui/irm/templates", session, csrf, url.Values{
		"name":          {"ConfidentialUI"},
		"description":   {"No print"},
		"reply_allowed": {"1"},
	})
	createBody := wantBody(t, createResp, http.StatusOK, "UI create IRM template")
	if !strings.Contains(createBody, "ConfidentialUI") {
		t.Fatalf("created template missing in IRM panel: %s", createBody)
	}

	tpls, err := d.ListIRMTemplates()
	if err != nil || len(tpls) != 1 {
		t.Fatalf("ListIRMTemplates = (%d, %v)", len(tpls), err)
	}
	delResp := htmxPOST(t, ts, "/admin/ui/irm/templates/"+strconv.FormatInt(tpls[0].ID, 10)+"/delete", session, csrf, url.Values{})
	delBody := wantBody(t, delResp, http.StatusOK, "UI delete IRM template")
	if strings.Contains(delBody, "ConfidentialUI") {
		t.Fatalf("deleted template still rendered: %s", delBody)
	}
}
