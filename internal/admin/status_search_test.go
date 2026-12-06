package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func searchHooksServer(t *testing.T, d *fakeDir) (*httptest.Server, *[]string) {
	t.Helper()
	var calls []string
	srv := NewServer(d, fakePaths{root: t.TempDir()}, []byte("test-secret"))
	srv.SetOperatorHooks(OperatorHooks{
		BackfillSearch: func(target string, rebuild bool) (string, error) {
			out := fmt.Sprintf("indexed %s (rebuild=%t)", target, rebuild)
			calls = append(calls, out)
			return out, nil
		},
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, &calls
}

func jsonPostWithSession(t *testing.T, ts *httptest.Server, path, session, csrf, body string) *http.Response {
	t.Helper()
	req := newRequest(t, http.MethodPost, ts.URL+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(csrfHeader, csrf)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	req.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrf})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestSearchBackfillRBACAndUI(t *testing.T) {
	deniedCases := []struct {
		name  string
		roles []directory.AdminRole
		perms []directory.Permission
	}{
		{
			name:  "domain_admin",
			perms: []directory.Permission{{Name: directory.PermDomainAdmin, Params: "1"}},
		},
		{
			name:  "system_ro",
			perms: []directory.Permission{{Name: directory.PermSystemAdminRO}},
		},
	}
	for _, tc := range deniedCases {
		t.Run(tc.name, func(t *testing.T) {
			d := &fakeDir{authOK: true, uid: 7, roles: tc.roles, perms: tc.perms}
			ts, calls := searchHooksServer(t, d)
			session, csrf := loginCookies(t, ts)

			uiResp := htmxPOST(t, ts, "/admin/ui/search-index/backfill", session, csrf, url.Values{"target": {"all"}})
			wantStatus(t, uiResp, http.StatusForbidden, tc.name+" ui search backfill")

			apiResp := jsonPostWithSession(t, ts, "/admin/search-index/backfill", session, csrf, `{"target":"all"}`)
			wantStatus(t, apiResp, http.StatusForbidden, tc.name+" api search backfill")

			if len(*calls) != 0 {
				t.Fatalf("%s unexpectedly invoked hook: %v", tc.name, *calls)
			}
		})
	}
}

func TestSearchBackfillSystemAdminAndCSRF(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 1, roles: []directory.AdminRole{{Role: directory.AdminSystem}}}
	ts, calls := searchHooksServer(t, d)
	session, csrf := loginCookies(t, ts)

	page := wantBody(t, authedGET(t, ts, "/admin/ui/status", session), http.StatusOK, "status page")
	if !strings.Contains(page, "/admin/ui/search-index/backfill") {
		t.Fatalf("status page missing search index backfill form")
	}

	badCSRFReq := newRequest(t, http.MethodPost, ts.URL+"/admin/ui/search-index/backfill", strings.NewReader("target=all"))
	badCSRFReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badCSRFReq.Header.Set(csrfHeader, "wrong-csrf")
	badCSRFReq.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	badCSRFReq.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrf})
	noCSRF, csrfErr := http.DefaultClient.Do(badCSRFReq)
	mustNoErr(t, csrfErr, "bad csrf search backfill request")
	wantStatus(t, noCSRF, http.StatusForbidden, "bad csrf search backfill")

	uiResp := htmxPOST(t, ts, "/admin/ui/search-index/backfill", session, csrf, url.Values{"target": {"alice@hermex.test"}, "rebuild": {"1"}})
	uiBody := wantBody(t, uiResp, http.StatusOK, "sysadmin ui search backfill")
	if !strings.Contains(uiBody, `class="ok"`) || !strings.Contains(uiBody, "indexed alice@hermex.test (rebuild=true)") {
		t.Fatalf("unexpected UI backfill response: %s", uiBody)
	}

	apiResp := jsonPostWithSession(t, ts, "/admin/search-index/backfill", session, csrf, `{"target":"all","rebuild":false}`)
	apiBody := wantBody(t, apiResp, http.StatusOK, "sysadmin api search backfill")
	var out struct {
		OK      bool   `json:"ok"`
		Summary string `json:"summary"`
	}
	if err := json.Unmarshal([]byte(apiBody), &out); err != nil || !out.OK || out.Summary != "indexed all (rebuild=false)" {
		t.Fatalf("unexpected JSON backfill body=%s err=%v", apiBody, err)
	}
	if len(*calls) != 2 {
		t.Fatalf("hook call count = %d, want 2", len(*calls))
	}
}
