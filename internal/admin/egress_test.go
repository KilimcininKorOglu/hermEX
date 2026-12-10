package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func TestAdminEgressPoolsRESTLifecycleAndFCrDNS(t *testing.T) {
	d := &fakeDir{
		authOK:       true,
		uid:          1,
		perms:        []directory.Permission{{Name: directory.PermSystemAdmin}},
		domainDetail: directory.DomainDetail{ID: 1, Name: "acme.test", OrgID: 2},
		orgs:         map[int64]directory.OrgInfo{2: {ID: 2, Name: "Acme"}},
	}
	res := fakeResolver{
		ptr:  map[string][]string{"198.51.100.10": {"mta1.acme.test."}},
		host: map[string][]string{"mta1.acme.test": {"198.51.100.10"}},
	}
	ts := adminServerDNS(t, d, res)
	sess, csrf := loginCookies(t, ts)

	poolID, ipID := assertEgressRESTCRUD(t, ts, sess, csrf, d)
	assertEgressFCrDNSAndAssignments(t, ts, sess, csrf, poolID, ipID)
}

func assertEgressRESTCRUD(t *testing.T, ts *httptest.Server, sess, csrf string, d *fakeDir) (int64, int64) {
	t.Helper()
	resp := authedPOST(t, ts, "/admin/egress-pools", sess, csrf, `{"name":"pool-a","description":"Main","is_default":true,"strict_local":true}`)
	body := wantBody(t, resp, http.StatusCreated, "create pool")
	var created struct {
		ID int64 `json:"id"`
	}
	mustNoErr(t, json.Unmarshal([]byte(body), &created), "decode pool create")

	ipResp := authedPOST(t, ts, "/admin/egress-pools/1/ips", sess, csrf,
		`{"ip":"198.51.100.10","helo_name":"mta1.acme.test","ptr_host":"mta1.acme.test","warmup_enabled":true,"warmup_profile":"standard"}`)
	ipBody := wantBody(t, ipResp, http.StatusCreated, "add ip")
	var ipCreated struct {
		ID int64 `json:"id"`
	}
	mustNoErr(t, json.Unmarshal([]byte(ipBody), &ipCreated), "decode ip create")

	updResp := authedPUT(t, ts, "/admin/egress-ips/1", sess, csrf, `{"weight":300,"helo_name":"mta1.acme.test"}`)
	wantBody(t, updResp, http.StatusNoContent, "update ip")
	if d.egressIPs[0].Weight != 300 {
		t.Fatalf("weight after update = %d, want 300", d.egressIPs[0].Weight)
	}

	pauseResp := authedPOST(t, ts, "/admin/egress-ips/1/pause", sess, csrf, `{"reason":"manual check"}`)
	wantBody(t, pauseResp, http.StatusNoContent, "pause ip")
	if !d.egressIPs[0].Paused || d.egressIPs[0].PauseReason != "manual check" {
		t.Fatalf("pause state = %+v", d.egressIPs[0])
	}

	resetResp := authedPOST(t, ts, "/admin/egress-ips/1/warmup/reset", sess, csrf, `{}`)
	wantBody(t, resetResp, http.StatusNoContent, "reset warmup")
	if d.egressIPs[0].Paused {
		t.Fatal("expected pause cleared after warmup reset")
	}
	return created.ID, ipCreated.ID
}

func assertEgressFCrDNSAndAssignments(t *testing.T, ts *httptest.Server, sess, csrf string, poolID, ipID int64) {
	t.Helper()
	if poolID <= 0 || ipID <= 0 {
		t.Fatalf("expected positive pool/ip IDs, got (%d, %d)", poolID, ipID)
	}
	wantBody(t, authedGET(t, ts, "/admin/egress-pools", sess), http.StatusOK, "list pools")
	wantBody(t, authedGET(t, ts, "/admin/egress-pools/1", sess), http.StatusOK, "get pool detail")
	fcr := wantBody(t, authedGET(t, ts, "/admin/egress-ips/1/check-fcrdns", sess), http.StatusOK, "fcrdns check")
	if !strings.Contains(fcr, `"ok":true`) {
		t.Fatalf("expected FCrDNS ok:true, got %s", fcr)
	}
	wantBody(t, authedPUT(t, ts, "/admin/domains/1/egress-pool", sess, csrf, `{"pool_id":1}`), http.StatusNoContent, "assign domain pool")
	wantBody(t, authedPUT(t, ts, "/admin/orgs/2/egress-pool", sess, csrf, `{"pool_id":1}`), http.StatusNoContent, "assign org pool")
	wantBody(t, authedPUT(t, ts, "/admin/domains/1/egress-pool", sess, csrf, `{"pool_id":0}`), http.StatusNoContent, "clear domain pool")
	wantBody(t, authedGET(t, ts, "/admin/egress-ips/0/check-fcrdns", sess), http.StatusBadRequest, "bad ip id")
	wantBody(t, authedDELETE(t, ts, "/admin/egress-ips/1", sess, csrf, ""), http.StatusNoContent, "delete ip")
	wantBody(t, authedDELETE(t, ts, "/admin/egress-pools/1", sess, csrf, ""), http.StatusNoContent, "delete pool")
}

func TestAdminEgressPoolsUIAndRBAC(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 10,
		perms:        []directory.Permission{{Name: directory.PermQueueOperator}},
		domainDetail: directory.DomainDetail{ID: 1, Name: "acme.test"},
		orgs:         map[int64]directory.OrgInfo{2: {ID: 2, Name: "Acme"}},
		egressPools:  []directory.EgressIPPool{{ID: 1, Name: "warm-pool", IsDefault: true, Enabled: true}},
		egressIPs:    []directory.EgressIP{{ID: 1, PoolID: 1, IP: "198.51.100.10", HeloName: "mta1.acme.test", Weight: 100, Enabled: true}},
	}
	res := fakeResolver{
		ptr:  map[string][]string{"198.51.100.10": {"mta1.acme.test."}},
		host: map[string][]string{"mta1.acme.test": {"198.51.100.10"}},
	}
	ts := adminServerDNS(t, d, res)
	sess, csrf := loginCookies(t, ts)

	assertQueueOperatorRBAC(t, ts, sess, csrf, d)
	assertSystemAdminUIEgressPages(t, d, res)
	assertReadOnlyAndDomainAdminDenied(t)
}

func assertQueueOperatorRBAC(t *testing.T, ts *httptest.Server, sess, csrf string, d *fakeDir) {
	t.Helper()
	wantBody(t, authedGET(t, ts, "/admin/egress-pools", sess), http.StatusOK, "queueop list")
	fcrBody := wantBody(t, authedGET(t, ts, "/admin/egress-ips/1/check-fcrdns", sess), http.StatusOK, "queueop fcrdns")
	if !strings.Contains(fcrBody, `"ok":true`) {
		t.Fatalf("expected FCrDNS ok:true, got %s", fcrBody)
	}
	wantBody(t, authedPOST(t, ts, "/admin/egress-ips/1/pause", sess, csrf, `{"reason":"high defer"}`), http.StatusNoContent, "queueop pause")
	wantBody(t, authedPOST(t, ts, "/admin/egress-ips/1/resume", sess, csrf, `{}`), http.StatusNoContent, "queueop resume")
	wantBody(t, authedPOST(t, ts, "/admin/egress-pools", sess, csrf, `{"name":"x"}`), http.StatusForbidden, "queueop cannot create pool")
	wantBody(t, authedDELETE(t, ts, "/admin/egress-ips/1", sess, csrf, ""), http.StatusForbidden, "queueop cannot delete IP")
	page := wantBody(t, authedGET(t, ts, "/admin/ui/egress-pools", sess), http.StatusOK, "queueop ui page")
	if !strings.Contains(page, "198.51.100.10") {
		t.Fatalf("expected egress pool UI page to show IP, got len=%d", len(page))
	}
	if d.egressIPs[0].Paused {
		t.Fatal("expected resumed IP")
	}
}

func assertSystemAdminUIEgressPages(t *testing.T, d *fakeDir, res DNSResolver) {
	t.Helper()
	d.perms = []directory.Permission{{Name: directory.PermSystemAdmin}}
	ts := adminServerDNS(t, d, res)
	sess, csrf := loginCookies(t, ts)

	respDom := authedEgressFormPOST(t, ts, "/admin/ui/domains/1/egress-pool", sess, csrf, "pool_id=1")
	domPanel := wantBody(t, respDom, http.StatusOK, "ui assign domain pool")
	if !strings.Contains(domPanel, "warm-pool") {
		t.Fatalf("expected domain egress panel to mention warm-pool, got %s", domPanel)
	}
	domPage := wantBody(t, authedGET(t, ts, "/admin/ui/domains/1", sess), http.StatusOK, "domain detail page")
	if !strings.Contains(domPage, "ip4:198.51.100.10") {
		t.Fatal("expected domain detail DNS prescription to include assigned egress ip4 in SPF")
	}
	orgPage := wantBody(t, authedGET(t, ts, "/admin/ui/orgs/2", sess), http.StatusOK, "org detail page")
	if !strings.Contains(orgPage, "/admin/ui/orgs/2/egress-pool") {
		t.Fatal("expected org detail page to include egress pool form")
	}
	fcrPartial := wantBody(t, authedGET(t, ts, "/admin/ui/egress-ips/1/check-fcrdns", sess), http.StatusOK, "ui fcrdns partial")
	if !strings.Contains(fcrPartial, "mta1.acme.test") {
		t.Fatalf("expected FCrDNS partial to show PTR host, got %s", fcrPartial)
	}
}

func assertReadOnlyAndDomainAdminDenied(t *testing.T) {
	t.Helper()
	dRO := &fakeDir{
		authOK: true, uid: 20,
		perms:       []directory.Permission{{Name: directory.PermSystemAdminRO}},
		egressPools: []directory.EgressIPPool{{ID: 1, Name: "p", Enabled: true}},
		egressIPs:   []directory.EgressIP{{ID: 1, PoolID: 1, IP: "198.51.100.10", Weight: 100, Enabled: true}},
	}
	tsRO := adminServer(t, dRO)
	sessRO, csrfRO := loginCookies(t, tsRO)
	wantBody(t, authedGET(t, tsRO, "/admin/egress-pools", sessRO), http.StatusOK, "ro list")
	wantBody(t, authedPOST(t, tsRO, "/admin/egress-ips/1/pause", sessRO, csrfRO, `{}`), http.StatusForbidden, "ro cannot pause")

	dDom := &fakeDir{
		authOK: true, uid: 30,
		perms: []directory.Permission{{Name: directory.PermDomainAdmin, Params: "1"}},
	}
	tsDom := adminServer(t, dDom)
	sessDom, csrfDom := loginCookies(t, tsDom)
	wantBody(t, authedGET(t, tsDom, "/admin/egress-pools", sessDom), http.StatusForbidden, "domain admin cannot read egress")
	wantBody(t, authedPOST(t, tsDom, "/admin/egress-pools", sessDom, csrfDom, `{"name":"x"}`), http.StatusForbidden, "domain admin cannot create egress")
}

func authedEgressFormPOST(t *testing.T, ts *httptest.Server, path, sess, csrf, formBody string) *http.Response {
	t.Helper()
	req := newRequest(t, http.MethodPost, ts.URL+path, strings.NewReader(formBody))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sess})
	req.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrf})
	req.Header.Set(csrfHeader, csrf)
	resp, err := noRedirectClient().Do(req)
	mustNoErr(t, err, "POST form "+path)
	return resp
}
