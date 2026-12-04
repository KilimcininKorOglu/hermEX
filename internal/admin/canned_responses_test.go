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

func apiReqWithSession(t *testing.T, ts *httptest.Server, method, path, session, csrf, body string) *http.Response {
	t.Helper()
	var req *http.Request
	var err error
	if body != "" {
		req, err = http.NewRequest(method, ts.URL+path, strings.NewReader(body))
	} else {
		req, err = http.NewRequest(method, ts.URL+path, nil)
	}
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if session != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	}
	if csrf != "" {
		req.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrf})
		req.Header.Set(csrfHeader, csrf)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestAdminCannedResponsesRESTAndSecurity(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 1,
		roles: []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}},
		domains: []directory.DomainInfo{
			{ID: 1, Name: "one.test"},
			{ID: 2, Name: "two.test"},
		},
		domainDetail: directory.DomainDetail{ID: 1, Name: "one.test"},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	wantStatus(t, apiReqWithSession(t, ts, http.MethodGet, "/admin/domains/1/canned-responses", "", "", ""), http.StatusUnauthorized, "unauth canned list")

	wantStatus(t, apiReqWithSession(t, ts, http.MethodGet, "/admin/domains/2/canned-responses", session, csrf, ""), http.StatusForbidden, "foreign domain list")
	wantStatus(t, apiReqWithSession(t, ts, http.MethodPost, "/admin/domains/2/canned-responses", session, csrf, `{"name":"X","body":"B"}`), http.StatusForbidden, "foreign domain create")

	wantStatus(t, apiReqWithSession(t, ts, http.MethodPost, "/admin/domains/1/canned-responses", session, csrf, `{`), http.StatusBadRequest, "bad json")
	wantStatus(t, apiReqWithSession(t, ts, http.MethodPost, "/admin/domains/1/canned-responses", session, csrf, `{"name":" ","shortcut":"bad space","body":"B"}`), http.StatusBadRequest, "invalid input")

	created := wantBody(t, apiReqWithSession(t, ts, http.MethodPost, "/admin/domains/1/canned-responses", session, csrf,
		`{"name":"Welcome","category":"Onboarding","shortcut":"/hi","subject":"Welcome {{sender_name}}","body":"Hello","is_html":false}`), http.StatusCreated, "create canned")
	var cr directory.CannedResponse
	if err := json.Unmarshal([]byte(created), &cr); err != nil {
		t.Fatalf("decode created: %v", err)
	}
	if cr.ID <= 0 || cr.Shortcut != "hi" {
		t.Fatalf("created = %+v, want id>0 and normalized shortcut hi", cr)
	}

	wantStatus(t, apiReqWithSession(t, ts, http.MethodPost, "/admin/domains/1/canned-responses", session, csrf,
		`{"name":"Second","shortcut":"hi","body":"Hello"}`), http.StatusConflict, "duplicate shortcut")

	wantStatus(t, apiReqWithSession(t, ts, http.MethodPut, "/admin/domains/1/canned-responses/1", session, csrf,
		`{"name":"Welcome Updated","category":"General","shortcut":"hi2","subject":"Subj","body":"<b>Hi</b>","is_html":true}`), http.StatusOK, "update canned")

	listed := wantBody(t, apiReqWithSession(t, ts, http.MethodGet, "/admin/domains/1/canned-responses", session, csrf, ""), http.StatusOK, "list canned")
	if !strings.Contains(listed, "Welcome Updated") || !strings.Contains(listed, "hi2") {
		t.Errorf("listed = %s", listed)
	}

	wantStatus(t, apiReqWithSession(t, ts, http.MethodDelete, "/admin/domains/1/canned-responses/999", session, csrf, ""), http.StatusNotFound, "delete missing")
	wantStatus(t, apiReqWithSession(t, ts, http.MethodDelete, "/admin/domains/1/canned-responses/1", session, csrf, ""), http.StatusOK, "delete canned")
}

func TestAdminCannedResponsesReadOnlyAndUI(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 2,
		perms:        []directory.Permission{{Name: directory.PermSystemAdminRO}},
		domains:      []directory.DomainInfo{{ID: 1, Name: "one.test"}},
		domainDetail: directory.DomainDetail{ID: 1, Name: "one.test"},
	}
	ts := adminServer(t, d)
	roSess, roCSRF := loginCookies(t, ts)
	wantStatus(t, apiReqWithSession(t, ts, http.MethodGet, "/admin/domains/1/canned-responses", roSess, roCSRF, ""), http.StatusOK, "ro list")
	wantStatus(t, apiReqWithSession(t, ts, http.MethodPost, "/admin/domains/1/canned-responses", roSess, roCSRF, `{"name":"N","body":"B"}`), http.StatusForbidden, "ro create")

	d.perms = nil
	d.roles = []directory.AdminRole{{Role: directory.AdminSystem}}
	session, csrf := loginCookies(t, ts)

	// Mismatched/missing CSRF header refused.
	badReq := newRequest(t, http.MethodPost, ts.URL+"/admin/ui/domains/1/canned-responses", strings.NewReader(url.Values{"name": {"A"}, "body": {"B"}}.Encode()))
	badReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badReq.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	badReq.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrf})
	badReq.Header.Set(csrfHeader, "wrong-csrf")
	badResp, err := http.DefaultClient.Do(badReq)
	if err != nil {
		t.Fatal(err)
	}
	wantStatus(t, badResp, http.StatusForbidden, "bad csrf")

	panel := wantBody(t, htmxPOST(t, ts, "/admin/ui/domains/1/canned-responses", session, csrf, url.Values{
		"name": {"UISnippet"}, "category": {"Support"}, "shortcut": {"sup"}, "subject": {"Re:"}, "body": {"Thanks"},
	}), http.StatusOK, "ui add canned")
	if !strings.Contains(panel, "UISnippet") || !strings.Contains(panel, "/sup") {
		t.Errorf("panel after add = %s", panel)
	}

	afterDel := wantBody(t, htmxPOST(t, ts, "/admin/ui/domains/1/canned-responses/1/delete", session, csrf, url.Values{}), http.StatusOK, "ui delete canned")
	if strings.Contains(afterDel, "UISnippet") {
		t.Errorf("panel after delete still has UISnippet: %s", afterDel)
	}
}
