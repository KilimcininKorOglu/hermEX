package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func uploadTestAsset(t *testing.T, tsURL, session, csrf string, payload []byte) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, tsURL+"/admin/branding/assets/org/2/logo", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("build upload req: %v", err)
	}
	req.Header.Set("Cookie", sessionCookie+"="+session+"; "+csrfCookie+"="+csrf)
	req.Header.Set("X-CSRF-Token", csrf)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("upload request: %v", err)
	}
	return resp
}

func TestWhiteLabelAdminAPIAndSecurity(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}},
		domainDetail: directory.DomainDetail{ID: 1, Name: "acme.test"},
		orgs:         map[int64]directory.OrgInfo{2: {ID: 2, Name: "AcmeCorp"}},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	unauthReq := httptest.NewRequest(http.MethodPut, ts.URL+"/admin/email-templates/settings", strings.NewReader(`{"welcome_auto_send":true}`))
	unauthRec, err := http.DefaultClient.Do(&http.Request{
		Method: http.MethodPut, URL: unauthReq.URL, Body: unauthReq.Body,
		Header: http.Header{"Content-Type": {"application/json"}},
	})
	if err != nil {
		t.Fatalf("unauth request: %v", err)
	}
	wantStatus(t, unauthRec, http.StatusUnauthorized, "unauth status")

	badTpl := `{"scope_type":"global","scope_id":0,"kind":"welcome","enabled":true,"subject_template":"Hi","html_template":"<script>alert(1)</script>","text_template":"hi"}`
	wantStatus(t, authedReq(t, ts, http.MethodPut, "/admin/email-templates", session, csrf, badTpl), http.StatusBadRequest, "unsafe template rejected")
	if len(d.systemEmailTemplates) != 0 {
		t.Fatal("unsafe template should not have been persisted")
	}

	orgBrand := `{"app_name":"Acme Org","primary_color":"#0f766e","privacy_url":"https://acme.test/privacy"}`
	wantStatus(t, authedReq(t, ts, http.MethodPut, "/admin/orgs/2/branding", session, csrf, orgBrand), http.StatusOK, "save org branding")

	goodTpl := `{"scope_type":"global","scope_id":0,"kind":"welcome","enabled":true,"subject_template":"Welcome {{.UserName}}","html_template":"<p>Hello {{.UserName}}</p>","text_template":"Hello {{.UserName}}"}`
	wantStatus(t, authedReq(t, ts, http.MethodPut, "/admin/email-templates", session, csrf, goodTpl), http.StatusOK, "save good template")

	prevResp := authedReq(t, ts, http.MethodPost, "/admin/email-templates/preview", session, csrf, `{"domain":"acme.test","kind":"welcome","subject_template":"Hi {{.UserName}}","html_template":"<p>{{.UserName}}</p>","text_template":"{{.UserName}}"}`)
	prevBody := wantBody(t, prevResp, http.StatusOK, "preview template")
	var prev map[string]string
	if err := json.Unmarshal([]byte(prevBody), &prev); err != nil {
		t.Fatalf("decode preview: %v", err)
	}
	if !strings.Contains(prev["Subject"], "Alice Kaya") {
		t.Fatalf("unexpected preview output: %+v", prev)
	}

	wantStatus(t, uploadTestAsset(t, ts.URL, session, csrf, []byte(`<svg><script>x</script></svg>`)), http.StatusBadRequest, "hostile svg upload rejected")
	png := []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 'I', 'H', 'D', 'R'}
	wantStatus(t, uploadTestAsset(t, ts.URL, session, csrf, png), http.StatusCreated, "valid png upload accepted")
	assertSystemTemplateLangAPI(t, ts, session, csrf)
}

func assertSystemTemplateLangAPI(t *testing.T, ts *httptest.Server, session, csrf string) {
	t.Helper()
	badLang := `{"scope_type":"global","scope_id":0,"kind":"security_alert","lang":"de","enabled":true,"subject_template":"Hi","html_template":"<p>Hi</p>","text_template":"Hi"}`
	wantStatus(t, authedReq(t, ts, http.MethodPut, "/admin/email-templates", session, csrf, badLang), http.StatusBadRequest, "unsupported lang rejected")
	trTpl := `{"scope_type":"global","scope_id":0,"kind":"security_alert","lang":"tr","enabled":true,"subject_template":"TR Uyarı {{.Reason}}","html_template":"<p>TR {{.Reason}}</p>","text_template":"TR {{.Reason}}"}`
	enTpl := `{"scope_type":"global","scope_id":0,"kind":"security_alert","lang":"en","enabled":true,"subject_template":"EN Alert {{.Reason}}","html_template":"<p>EN {{.Reason}}</p>","text_template":"EN {{.Reason}}"}`
	wantStatus(t, authedReq(t, ts, http.MethodPut, "/admin/email-templates", session, csrf, trTpl), http.StatusOK, "save TR security alert")
	wantStatus(t, authedReq(t, ts, http.MethodPut, "/admin/email-templates", session, csrf, enTpl), http.StatusOK, "save EN security alert")
	listTR := wantBody(t, authedReq(t, ts, http.MethodGet, "/admin/email-templates?kind=security_alert&lang=tr", session, csrf, ""), http.StatusOK, "list TR templates")
	if !strings.Contains(listTR, "TR Uyarı") || strings.Contains(listTR, "EN Alert") {
		t.Fatalf("unexpected TR filtered list: %s", listTR)
	}
	prevTR := wantBody(t, authedReq(t, ts, http.MethodPost, "/admin/email-templates/preview", session, csrf, `{"domain":"acme.test","kind":"security_alert","lang":"tr"}`), http.StatusOK, "preview TR default")
	if !strings.Contains(prevTR, "Güvenlik uyarısı:") || !strings.Contains(prevTR, "Yeni cihazdan giriş") {
		t.Fatalf("expected TR template and sample preview, got: %s", prevTR)
	}
	uiBody := wantBody(t, authedReq(t, ts, http.MethodGet, "/admin/ui/email-templates?scope_type=global&scope_id=0&kind=security_alert&lang=tr", session, csrf, ""), http.StatusOK, "load TR template in UI editor")
	if !strings.Contains(uiBody, "TR Uyarı {{.Reason}}") || !strings.Contains(uiBody, `value="tr" selected`) {
		t.Fatalf("UI editor did not prefill TR template: %s", uiBody)
	}
	wantStatus(t, authedReq(t, ts, http.MethodDelete, "/admin/email-templates/global/0/security_alert?lang=tr", session, csrf, ""), http.StatusNoContent, "delete TR template")
	listEN := wantBody(t, authedReq(t, ts, http.MethodGet, "/admin/email-templates?kind=security_alert&lang=en", session, csrf, ""), http.StatusOK, "list EN after TR delete")
	if !strings.Contains(listEN, "EN Alert") {
		t.Fatalf("EN template should remain after deleting TR: %s", listEN)
	}
}
