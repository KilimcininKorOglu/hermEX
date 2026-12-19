package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"hermex/internal/directory"
)

func TestCentralSignaturesAndMailMergeAdminAPI(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}},
		domains:      []directory.DomainInfo{{ID: 1, Name: "acme.test", OrgID: 10}},
		domainDetail: directory.DomainDetail{ID: 1, Name: "acme.test"},
		users:        []directory.UserInfo{{ID: 1, Username: "alice@acme.test"}},
		userProps:    map[uint32]string{0x3001001F: "Alice", 0x3A17001F: "Lead", 0x3A18001F: "Engineering"},
		userGroups:   map[string][]string{"alice@acme.test": {"eng@acme.test"}},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	assertAdminSigTemplateCRUD(t, ts, session, csrf)
	assertAdminBannerCRUDAndPreview(t, ts, session, csrf)
	assertAdminMailMergeSettingsAndJobs(t, ts, session, csrf)
	assertAdminSigReadOnlyForbidden(t, d)
}

func assertAdminSigTemplateCRUD(t *testing.T, ts *httptest.Server, session, csrf string) {
	t.Helper()
	body := `{"name":"Eng Sig","scope_type":"global","priority":10,"enabled":true,"direction":"external","departments":["Engineering"],"html_template":"<p>{name} - {title}</p>","suppress_personal":true}`
	resp := doUnsubAuthed(t, ts, session, csrf, http.MethodPost, "/admin/signature-templates", body)
	closeBody(t, resp.Body)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create template status = %d, want 201", resp.StatusCode)
	}
	listResp := doUnsubAuthed(t, ts, session, csrf, http.MethodGet, "/admin/signature-templates", "")
	closeBody(t, listResp.Body)
	if listResp.StatusCode != http.StatusOK {
		t.Fatalf("list templates status = %d, want 200", listResp.StatusCode)
	}
}

func assertAdminBannerCRUDAndPreview(t *testing.T, ts *httptest.Server, session, csrf string) {
	t.Helper()
	body := `{"name":"Launch","scope_type":"global","enabled":true,"direction":"external","link_url":"https://acme.test/launch","alt_text":"Launch"}`
	resp := doUnsubAuthed(t, ts, session, csrf, http.MethodPost, "/admin/campaign-banners", body)
	closeBody(t, resp.Body)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create banner status = %d, want 201", resp.StatusCode)
	}
	pResp := doUnsubAuthed(t, ts, session, csrf, http.MethodPost, "/admin/signatures/preview", `{"sender":"alice@acme.test","direction":"external"}`)
	var out map[string]any
	mustNoErr(t, json.NewDecoder(pResp.Body).Decode(&out), "decode preview")
	closeBody(t, pResp.Body)
	if pResp.StatusCode != http.StatusOK || out["matched"] != true {
		t.Fatalf("preview = (%d, %+v)", pResp.StatusCode, out)
	}
}

func assertAdminMailMergeSettingsAndJobs(t *testing.T, ts *httptest.Server, session, csrf string) {
	t.Helper()
	resp := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/mail-merge-settings", `{"max_recipients_per_job":120,"send_delay_ms":100}`)
	closeBody(t, resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("put mail-merge-settings status = %d, want 200", resp.StatusCode)
	}
	jResp := doUnsubAuthed(t, ts, session, csrf, http.MethodGet, "/admin/mail-merge/jobs", "")
	closeBody(t, jResp.Body)
	if jResp.StatusCode != http.StatusOK {
		t.Fatalf("get mail-merge/jobs status = %d, want 200", jResp.StatusCode)
	}
}

func assertAdminSigReadOnlyForbidden(t *testing.T, d *fakeDir) {
	t.Helper()
	roDir := &fakeDir{
		authOK:       true,
		uid:          9,
		perms:        []directory.Permission{{Name: directory.PermSystemAdminRO}},
		sigTemplates: d.sigTemplates,
	}
	ts := adminServer(t, roDir)
	session, csrf := loginCookies(t, ts)
	resp := doUnsubAuthed(t, ts, session, csrf, http.MethodPost, "/admin/signature-templates", `{"name":"X","scope_type":"global","html_template":"<p>x</p>"}`)
	closeBody(t, resp.Body)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("read-only admin create status = %d, want 403", resp.StatusCode)
	}
}
