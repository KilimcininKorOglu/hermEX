package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func TestAdminSieveExtListsRBACAndCRUD(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 1, roles: []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}}}
	srv := NewServer(d, fakePaths{root: t.TempDir()}, []byte("sext-secret"))
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	wantStatus(t, apiReqWithSession(t, ts, http.MethodGet, "/admin/sieve-ext-lists", "", "", ""), http.StatusUnauthorized, "unauth")

	sess, csrf := loginCookies(t, ts)
	wantStatus(t, apiReqWithSession(t, ts, http.MethodPut, "/admin/sieve-ext-lists", sess, csrf, `{"domain_id":0,"name":"sys","enabled":true}`), http.StatusForbidden, "dom admin system forbidden")
	wantStatus(t, apiReqWithSession(t, ts, http.MethodPut, "/admin/sieve-ext-lists", sess, csrf, `{"domain_id":2,"name":"other","enabled":true}`), http.StatusForbidden, "dom admin other domain forbidden")
	wantStatus(t, apiReqWithSession(t, ts, http.MethodPut, "/admin/sieve-ext-lists", sess, csrf, `{"domain_id":1,"name":"bad/name","enabled":true}`), http.StatusBadRequest, "invalid name")
	if len(d.sieveExtLists) != 0 {
		t.Fatalf("refusals created lists: %+v", d.sieveExtLists)
	}

	wantStatus(t, apiReqWithSession(t, ts, http.MethodPut, "/admin/sieve-ext-lists", sess, csrf, `{"domain_id":1,"name":"vip","description":"VIP","enabled":true,"members":["a@one.test"]}`), http.StatusOK, "create vip")
	wantStatus(t, apiReqWithSession(t, ts, http.MethodPut, "/admin/sieve-ext-lists/members", sess, csrf, `{"domain_id":1,"name":"vip","members":["b@one.test","c@one.test"]}`), http.StatusOK, "update members")
	body := wantBody(t, apiReqWithSession(t, ts, http.MethodGet, "/admin/sieve-ext-lists/detail?domain_id=1&name=vip", sess, csrf, ""), http.StatusOK, "detail vip")
	if !strings.Contains(body, "b@one.test") || !strings.Contains(body, "c@one.test") {
		t.Fatalf("detail body missing updated members: %s", body)
	}
	wantStatus(t, apiReqWithSession(t, ts, http.MethodDelete, "/admin/sieve-ext-lists?domain_id=1&name=vip", sess, csrf, ""), http.StatusNoContent, "delete vip")
	if len(d.sieveExtLists) != 0 {
		t.Fatalf("expected empty list after delete: %+v", d.sieveExtLists)
	}
}
