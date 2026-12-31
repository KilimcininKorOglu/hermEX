package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
)

func TestSecurityTxtRESTRBACAndUI(t *testing.T) {
	dir := &fakeDir{
		authOK:  true,
		uid:     1,
		roles:   []directory.AdminRole{{Role: directory.AdminSystem}},
		domains: []directory.DomainInfo{{ID: 10, Name: "alpha.test"}, {ID: 20, Name: "beta.test"}},
	}
	ts := adminServer(t, dir)
	sess, csrf := loginCookies(t, ts)
	exp := time.Now().UTC().Add(120 * 24 * time.Hour).Truncate(time.Second).Format(time.RFC3339)

	assertSysAdminSecTxtLifecycle(t, ts, sess, csrf, exp)
	assertScopedDomainAndROSecTxt(t, dir, exp)
}

func assertSysAdminSecTxtLifecycle(t *testing.T, ts *httptest.Server, sess, csrf, exp string) {
	t.Helper()
	if body := wantBody(t, authedGET(t, ts, "/admin/security-txt/overrides", sess), http.StatusOK, "empty overrides"); !strings.Contains(body, `"overrides":[]`) {
		t.Fatalf("expected non-nil empty overrides: %s", body)
	}
	wantStatus(t, authedJSON(t, ts, http.MethodPut, "/admin/security-txt", `{"domain_id":0,"enabled":true,"contacts":["http://bad.test"],"expires":"`+exp+`"}`, sess, csrf), http.StatusBadRequest, "http contact rejected")
	wantStatus(t, authedJSON(t, ts, http.MethodPost, "/admin/security-txt/key/generate", `{"domain_id":0,"algorithm":"curve25519","expiry_days":365}`, sess, csrf), http.StatusOK, "generate key")
	wantStatus(t, authedJSON(t, ts, http.MethodPut, "/admin/security-txt", `{"domain_id":0,"enabled":true,"sign_mode":"managed","contacts":["mailto:sec@alpha.test"],"expires":"`+exp+`"}`, sess, csrf), http.StatusOK, "save managed")

	preview := wantBody(t, authedGET(t, ts, "/admin/security-txt/preview?domain_id=0&host=mail.alpha.test", sess), http.StatusOK, "preview")
	if !strings.Contains(preview, "BEGIN PGP SIGNED MESSAGE") || !strings.Contains(preview, "Canonical: https://mail.alpha.test/.well-known/security.txt") {
		t.Fatalf("unexpected preview: %s", preview)
	}
	uiBody := wantBody(t, authedGET(t, ts, "/admin/ui/security-center", sess), http.StatusOK, "security center UI")
	if !strings.Contains(uiBody, "security-txt-panel") {
		t.Fatalf("security-center missing security-txt-panel")
	}
	wantStatus(t, authedJSON(t, ts, http.MethodDelete, "/admin/security-txt?domain_id=0", "", sess, csrf), http.StatusBadRequest, "global delete rejected")
}

func assertScopedDomainAndROSecTxt(t *testing.T, base *fakeDir, exp string) {
	t.Helper()
	domDir := &fakeDir{
		authOK: true, uid: 2,
		roles:   []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 10}},
		domains: base.domains,
	}
	domTS := adminServer(t, domDir)
	dSess, dCSRF := loginCookies(t, domTS)
	wantStatus(t, authedJSON(t, domTS, http.MethodPut, "/admin/security-txt", `{"domain_id":0,"enabled":true,"contacts":["mailto:x@alpha.test"],"expires":"`+exp+`"}`, dSess, dCSRF), http.StatusForbidden, "domain admin cannot edit global")
	wantStatus(t, authedJSON(t, domTS, http.MethodPut, "/admin/security-txt", `{"domain_id":20,"enabled":true,"contacts":["mailto:x@beta.test"],"expires":"`+exp+`"}`, dSess, dCSRF), http.StatusForbidden, "domain admin cannot edit other domain")
	wantStatus(t, authedJSON(t, domTS, http.MethodPut, "/admin/security-txt", `{"domain_id":10,"enabled":true,"contacts":["mailto:x@alpha.test"],"expires":"`+exp+`"}`, dSess, dCSRF), http.StatusOK, "domain admin edits own domain")

	roDir := &fakeDir{
		authOK: true, uid: 3,
		perms:   []directory.Permission{{Name: directory.PermSystemAdminRO}},
		domains: base.domains,
	}
	roTS := adminServer(t, roDir)
	rSess, rCSRF := loginCookies(t, roTS)
	wantStatus(t, authedGET(t, roTS, "/admin/security-txt?domain_id=0", rSess), http.StatusOK, "ro reads global")
	wantStatus(t, authedJSON(t, roTS, http.MethodPut, "/admin/security-txt", `{"domain_id":0,"enabled":false}`, rSess, rCSRF), http.StatusForbidden, "ro cannot write")
}
