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

func mustDecodeThemeState(t *testing.T, body string) directory.BrandingThemeState {
	t.Helper()
	var state directory.BrandingThemeState
	if err := json.Unmarshal([]byte(body), &state); err != nil {
		t.Fatalf("decode theme state: %v (body=%s)", err, body)
	}
	return state
}

func reqWithCookie(t *testing.T, method, rawURL, session, csrf string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if session != "" {
		req.Header.Set("Cookie", sessionCookie+"="+session+"; "+csrfCookie+"="+csrf)
	}
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	return req
}

func assertEditorUIAndUnauth(t *testing.T, ts *httptest.Server, session string) {
	t.Helper()
	uiResp, err := http.DefaultClient.Do(reqWithCookie(t, http.MethodGet, ts.URL+"/admin/ui/branding/editor?scope=domain&id=1", session, ""))
	if err != nil {
		t.Fatal(err)
	}
	uiBody := wantBody(t, uiResp, http.StatusOK, "theme editor page")
	if !strings.Contains(uiBody, "te-preview-stage") || !strings.Contains(uiBody, "branding-editor.js") {
		t.Fatalf("theme editor HTML missing preview workspace")
	}
	req := httptest.NewRequest(http.MethodGet, ts.URL+"/admin/branding/editor/domain/1", nil)
	resp, err := http.DefaultClient.Do(&http.Request{Method: http.MethodGet, URL: req.URL})
	if err != nil {
		t.Fatal(err)
	}
	wantStatus(t, resp, http.StatusUnauthorized, "unauth status")
}

func assertEditorDraftPublishRollback(t *testing.T, ts *httptest.Server, d *fakeDir, session, csrf string) {
	t.Helper()
	badDraft := `{"border_radius":"999px; color:red","primary_color":"#0f766e"}`
	wantStatus(t, authedReq(t, ts, http.MethodPut, "/admin/branding/editor/domain/1/draft", session, csrf, badDraft), http.StatusBadRequest, "bad token rejected")

	d.branding = directory.DomainBranding{AppName: "LiveV1", PrimaryColor: "#111111"}
	d.brandingSet = true
	goodDraft := `{"app_name":"DraftV2","primary_color":"#0f766e","login_layout":"centered","logo_align":"center","logo_size":"lg","sidebar_logo_mode":"logo-only","border_radius":"lg","font_family":"inter"}`
	state := mustDecodeThemeState(t, wantBody(t, authedReq(t, ts, http.MethodPut, "/admin/branding/editor/domain/1/draft", session, csrf, goodDraft), http.StatusOK, "save draft"))
	if !state.HasDraft || state.Published.AppName != "LiveV1" || state.Draft.AppName != "DraftV2" {
		t.Fatalf("unexpected draft state: %+v", state)
	}

	pub := mustDecodeThemeState(t, wantBody(t, authedReq(t, ts, http.MethodPost, "/admin/branding/editor/domain/1/publish", session, csrf, ""), http.StatusOK, "publish draft"))
	if pub.HasDraft || !pub.HasPrevious || pub.Published.AppName != "DraftV2" || pub.Previous.AppName != "LiveV1" {
		t.Fatalf("unexpected published state: %+v", pub)
	}

	rb := mustDecodeThemeState(t, wantBody(t, authedReq(t, ts, http.MethodPost, "/admin/branding/editor/domain/1/rollback", session, csrf, ""), http.StatusOK, "rollback"))
	if rb.Published.AppName != "LiveV1" {
		t.Fatalf("expected rollback to LiveV1, got %+v", rb.Published)
	}
}

func assertDomainAdminScopedEditor(t *testing.T) {
	t.Helper()
	d := &fakeDir{
		authOK:       true,
		uid:          9,
		roles:        []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}},
		domains:      []directory.DomainInfo{{ID: 1, Name: "acme.test"}, {ID: 2, Name: "other.test"}},
		domainDetail: directory.DomainDetail{ID: 1, Name: "acme.test"},
		orgs:         map[int64]directory.OrgInfo{2: {ID: 2, Name: "Acme"}},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	form := url.Values{"app_name": {"ScopedDraft"}, "primary_color": {"#0f766e"}, "login_layout": {"centered"}}
	wantStatus(t, htmxPUT(t, ts, "/admin/ui/branding/editor/domain/1/draft", session, csrf, form), http.StatusOK, "scoped domain admin draft save")
	if d.brandingDraft.AppName != "ScopedDraft" || d.brandingDraft.LoginLayout != "centered" {
		t.Fatalf("UI draft form values not persisted: %+v", d.brandingDraft)
	}
	wantStatus(t, htmxPUT(t, ts, "/admin/ui/branding/editor/domain/2/draft", session, csrf, form), http.StatusForbidden, "cross-domain denied")
	wantStatus(t, authedReq(t, ts, http.MethodPut, "/admin/branding/editor/org/2/draft", session, csrf, `{"app_name":"Evil"}`), http.StatusForbidden, "org denied")
}

func TestBrandingEditorUIAndAPILifecycle(t *testing.T) {
	d := &fakeDir{
		authOK:       true,
		uid:          7,
		roles:        []directory.AdminRole{{Role: directory.AdminSystem}},
		domains:      []directory.DomainInfo{{ID: 1, Name: "acme.test"}},
		domainDetail: directory.DomainDetail{ID: 1, Name: "acme.test"},
		orgs:         map[int64]directory.OrgInfo{2: {ID: 2, Name: "Acme"}},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	assertEditorUIAndUnauth(t, ts, session)
	assertEditorDraftPublishRollback(t, ts, d, session, csrf)

	form := url.Values{"app_name": {"LegacySave"}, "primary_color": {"#223344"}}
	d.branding.LoginLayout = "split"
	d.branding.BorderRadius = "lg"
	wantStatus(t, htmxPUT(t, ts, "/admin/ui/domains/1/branding", session, csrf, form), http.StatusOK, "legacy form save")
	if d.branding.AppName != "LegacySave" || d.branding.PrimaryColor != "#223344" || d.branding.LoginLayout != "split" || d.branding.BorderRadius != "lg" {
		t.Fatalf("legacy form did not update values or wiped theme tokens: %+v", d.branding)
	}
	assertDomainAdminScopedEditor(t)
}
