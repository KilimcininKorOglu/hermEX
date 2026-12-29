package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func TestDomainOnboardingPublicDisabledAndScopedAuth(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 1,
		roles: []directory.AdminRole{{Role: directory.AdminSystem}},
		orgs:  map[int64]directory.OrgInfo{1: {ID: 1, Name: "Org1"}, 2: {ID: 2, Name: "Org2"}},
	}
	res := &fakeResolver{txt: map[string][]string{}}
	ts := adminServerDNS(t, d, res)
	session, csrf := loginCookies(t, ts)

	// Public signup is disabled by default and returns 403 on both API and UI.
	pubResp := postJSON(t, ts, "/admin/onboarding/public", `{"domain_name":"pub.test","org_name":"Pub","admin_local_part":"admin","admin_password":"StrongPass!123"}`)
	wantStatus(t, pubResp, http.StatusForbidden, "public API disabled by default")

	uiResp, err := http.Get(ts.URL + "/admin/ui/register-domain")
	if err != nil {
		t.Fatal(err)
	}
	wantStatus(t, uiResp, http.StatusForbidden, "public UI disabled by default")

	// System admin enables public signup dynamically.
	putResp := authedPUT(t, ts, "/admin/onboarding/settings", session, csrf, `{"public_signup_enabled":true}`)
	wantStatus(t, putResp, http.StatusOK, "enable public signup")

	pubCreate := postJSON(t, ts, "/admin/onboarding/public", `{"domain_name":"pub.test","org_name":"Pub","admin_local_part":"owner","admin_password":"StrongPass!123"}`)
	var pubOut publicOnboardingResponse
	if err := json.Unmarshal(readStatusBody(t, pubCreate, http.StatusCreated, "public API create"), &pubOut); err != nil {
		t.Fatalf("decode public create: %v", err)
	}
	if pubOut.StatusToken == "" || pubOut.VerifyRecordName != "_hermex-verify.pub.test" {
		t.Fatalf("unexpected public create payload: %+v", pubOut)
	}

	getPub, err := http.Get(ts.URL + "/admin/onboarding/public/" + pubOut.StatusToken)
	if err != nil {
		t.Fatal(err)
	}
	wantStatus(t, getPub, http.StatusOK, "public status lookup")

	// OrgAdmin scoped to org 1 cannot create orgs or claim org 2.
	orgDir := &fakeDir{
		authOK: true, uid: 22,
		roles: []directory.AdminRole{{Role: directory.AdminOrg, ScopeID: 1}},
		orgs:  map[int64]directory.OrgInfo{1: {ID: 1, Name: "Org1"}, 2: {ID: 2, Name: "Org2"}},
	}
	orgTS := adminServerDNS(t, orgDir, res)
	orgSess, orgCSRF := loginCookies(t, orgTS)
	badCreateOrg := authedPOST(t, orgTS, "/admin/onboarding/requests", orgSess, orgCSRF, `{"domain_name":"x.test","create_org":true,"org_name":"X"}`)
	wantStatus(t, badCreateOrg, http.StatusForbidden, "org admin cannot create org")
	badForeignOrg := authedPOST(t, orgTS, "/admin/onboarding/requests", orgSess, orgCSRF, `{"domain_name":"x.test","org_id":2}`)
	wantStatus(t, badForeignOrg, http.StatusForbidden, "org admin cannot claim foreign org")
	okOwnOrg := authedPOST(t, orgTS, "/admin/onboarding/requests", orgSess, orgCSRF, `{"domain_name":"own.test","org_id":1}`)
	wantStatus(t, okOwnOrg, http.StatusCreated, "org admin own org claim")
}

type onboardingVerifyReply struct {
	Verified bool                              `json:"verified"`
	Request  directory.DomainOnboardingRequest `json:"request"`
}

func setupOnboardingVerifyEnv(t *testing.T) (*fakeDir, *fakeResolver, *Server, *httptest.Server, int64) {
	t.Helper()
	d := &fakeDir{
		authOK: true, uid: 1,
		roles: []directory.AdminRole{{Role: directory.AdminSystem}},
		orgs:  map[int64]directory.OrgInfo{1: {ID: 1, Name: "Acme"}},
	}
	res := &fakeResolver{txt: map[string][]string{}}
	srv := NewServer(d, fakePaths{root: t.TempDir()}, []byte("test-secret"))
	srv.resolver = res
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	state := &mockDNSWebhookState{records: map[string]mockDNSWebhookRec{}}
	hook := startMockDNSWebhook(t, state)
	t.Cleanup(hook.Close)
	provID, err := d.CreateACMEDNSProvider(directory.ACMEDNSProvider{
		Name: "wh-onboard", Provider: directory.ACMEDNSProviderWebhook, Enabled: true,
		Config: map[string]string{"endpoint": hook.URL, "allow_internal": "true"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return d, res, srv, ts, provID
}

func postVerifyOnboarding(t *testing.T, ts *httptest.Server, reqID, session, csrf string) onboardingVerifyReply {
	t.Helper()
	resp := authedPOST(t, ts, "/admin/onboarding/requests/"+reqID+"/verify", session, csrf, `{}`)
	var out onboardingVerifyReply
	if err := json.Unmarshal(readStatusBody(t, resp, http.StatusOK, "verify onboarding"), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func assertProvisionedStatuses(t *testing.T, req directory.DomainOnboardingRequest) {
	t.Helper()
	if req.Status != directory.OnboardingStatusActive {
		t.Fatalf("expected active status, got %+v", req)
	}
	if req.DKIMStatus != directory.OnboardingStepPendingDNS {
		t.Fatalf("dkim should await live DNS propagation, got %q", req.DKIMStatus)
	}
	if req.DNSSyncStatus != directory.OnboardingStepOK {
		t.Fatalf("expected dns sync ok, got status=%q err=%q", req.DNSSyncStatus, req.DNSSyncError)
	}
	if req.ACMEStatus != directory.OnboardingStepTriggered {
		t.Fatalf("expected acme triggered, got %q", req.ACMEStatus)
	}
}

func TestDomainOnboardingVerifyAndProvisionFlow(t *testing.T) {
	d, res, srv, ts, provID := setupOnboardingVerifyEnv(t)
	session, csrf := loginCookies(t, ts)
	createResp := authedPOST(t, ts, "/admin/onboarding/requests", session, csrf,
		`{"domain_name":"onboard.test","org_id":1,"dns_provider_id":`+jsonInt64(provID)+`}`)
	var created struct {
		Request directory.DomainOnboardingRequest `json:"request"`
	}
	if err := json.Unmarshal(readStatusBody(t, createResp, http.StatusCreated, "create onboarding request"), &created); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	reqID := jsonInt64(created.Request.ID)

	missOut := postVerifyOnboarding(t, ts, reqID, session, csrf)
	if missOut.Verified || missOut.Request.Status != directory.OnboardingStatusPending || missOut.Request.CheckCount != 1 {
		t.Fatalf("unexpected miss verify result: %+v", missOut)
	}

	res.txt[created.Request.VerifyRecordName] = []string{created.Request.VerifyRecordValue}
	okOut := postVerifyOnboarding(t, ts, reqID, session, csrf)
	if !okOut.Verified {
		t.Fatalf("expected verified=true, got %+v", okOut)
	}
	assertProvisionedStatuses(t, okOut.Request)

	assertDKIMEnabledOnRetry(t, d, res, srv, created.Request.ID, "onboard.test")
	assertOnboardingUIPage(t, ts, session, "onboard.test")
}

func assertDKIMEnabledOnRetry(t *testing.T, d *fakeDir, res *fakeResolver, srv *Server, reqID int64, domain string) {
	t.Helper()
	dkimInfo, hasKey, err := d.GetDKIMKeyInfo(domain)
	if err != nil || !hasKey {
		t.Fatalf("expected generated DKIM key: found=%v err=%v", hasKey, err)
	}
	res.txt[dkimInfo.Selector+"._domainkey."+domain] = []string{dkimInfo.PublicTXT}
	retried, err := srv.RetryDomainOnboardingRequest(context.Background(), reqID, "tester")
	if err != nil || retried.DKIMStatus != directory.OnboardingStepOK {
		t.Fatalf("expected dkim ok after retry: status=%q err=%v", retried.DKIMStatus, err)
	}
	afterKey, _, err := d.GetDKIMKeyInfo(domain)
	if err != nil || !afterKey.Enabled {
		t.Fatalf("expected DKIM enabled after TXT verify: enabled=%v err=%v", afterKey.Enabled, err)
	}
}

func assertOnboardingUIPage(t *testing.T, ts *httptest.Server, session, wantDomain string) {
	t.Helper()
	uiReq := newRequest(t, "GET", ts.URL+"/admin/ui/onboarding", nil)
	uiReq.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	uiPage, err := http.DefaultClient.Do(uiReq)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(readStatusBody(t, uiPage, http.StatusOK, "admin onboarding UI page")), wantDomain) {
		t.Fatalf("expected %s on onboarding UI page", wantDomain)
	}
}

func readStatusBody(t *testing.T, resp *http.Response, want int, label string) []byte {
	t.Helper()
	body := readBody(t, resp)
	if resp.StatusCode != want {
		t.Fatalf("%s: status %d, want %d (body=%q)", label, resp.StatusCode, want, string(body))
	}
	return body
}

func jsonInt64(v int64) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func postJSON(t *testing.T, ts *httptest.Server, path, body string) *http.Response {
	t.Helper()
	resp, err := http.Post(ts.URL+path, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestPublicOnboardingCSRFCookieAlwaysSecure(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://admin.test/admin/ui/register-domain", nil)
	req.Header.Set("X-Forwarded-Proto", "http")
	tok := ensurePublicOnboardingCSRF(rec, req)
	if tok == "" {
		t.Fatal("expected non-empty CSRF token")
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly {
		t.Fatalf("expected single Secure+HttpOnly cookie, got %+v", cookies)
	}
}
