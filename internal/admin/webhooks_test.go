package admin

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/webhooks"
)

type capturedAdminWebhook struct {
	id  string
	ts  string
	sig string
	ev  string
	raw []byte
}

type multiRoleWebhookDir struct {
	*fakeDir
	permsByUser map[int64][]directory.Permission
}

func (m *multiRoleWebhookDir) EffectivePermissions(userID int64) ([]directory.Permission, error) {
	return m.permsByUser[userID], nil
}

func newWebhookAPIFakeDir() *multiRoleWebhookDir {
	d := newObsFakeDir(directory.AdminRole{Role: "SystemAdmin"})
	d.domains = []directory.DomainInfo{
		{ID: 1, Name: "a.test"},
		{ID: 2, Name: "b.test"},
	}
	return &multiRoleWebhookDir{
		fakeDir: d,
		permsByUser: map[int64][]directory.Permission{
			1: {{Name: directory.PermSystemAdmin}},
			2: {{Name: directory.PermSystemAdminRO}},
			3: {{Name: directory.PermDomainAdmin, Params: "1"}},
		},
	}
}

func newWebhookTestServer(t *testing.T, dir Directory) (*Server, *httptest.Server) {
	t.Helper()
	srv := NewServer(dir, fakePaths{root: t.TempDir()}, []byte("webhook-test-admin-secret-key-32b"))
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return srv, ts
}

func doAdminWebhookJSONReq(t *testing.T, method, target, sess, csrf string, body any) (int, string) {
	t.Helper()
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, target, r)
	if err != nil {
		t.Fatal(err)
	}
	if sess != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sess})
	}
	if csrf != "" {
		req.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrf})
		req.Header.Set(csrfHeader, csrf)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, readRespBody(t, resp)
}

func startAdminWebhookSink(t *testing.T, statusFn func() int) (*httptest.Server, *[]capturedAdminWebhook, *sync.Mutex) {
	t.Helper()
	var mu sync.Mutex
	var got []capturedAdminWebhook
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, rerr := io.ReadAll(r.Body)
		if rerr != nil {
			http.Error(w, rerr.Error(), http.StatusInternalServerError)
			return
		}
		mu.Lock()
		got = append(got, capturedAdminWebhook{
			id:  r.Header.Get("webhook-id"),
			ts:  r.Header.Get("webhook-timestamp"),
			sig: r.Header.Get("webhook-signature"),
			ev:  r.Header.Get("X-Hermex-Event"),
			raw: raw,
		})
		mu.Unlock()
		w.WriteHeader(statusFn())
	}))
	t.Cleanup(ts.Close)
	return ts, &got, &mu
}

func assertSystemAdminCreateAndDomainScoping(t *testing.T, baseURL, sessSys, csrfSys, sessDom, csrfDom string) {
	t.Helper()
	cGlobal, rawGlobal := doAdminWebhookJSONReq(t, http.MethodPost, baseURL+"/admin/webhooks/subscriptions", sessSys, csrfSys, map[string]any{
		"name": "Global Hook", "scope_type": "global", "url": "https://hooks.example.com/g", "events": []string{"*"},
	})
	if cGlobal != http.StatusCreated || !strings.Contains(rawGlobal, `"secret":"whsec_`) {
		t.Fatalf("global create = %d, %s", cGlobal, rawGlobal)
	}
	cDom, rawDom := doAdminWebhookJSONReq(t, http.MethodPost, baseURL+"/admin/webhooks/subscriptions", sessDom, csrfDom, map[string]any{
		"name": "Dom1 Hook", "scope_type": "domain", "domain_id": 1, "url": "https://hooks.example.com/d1", "events": []string{"directory.user.*"},
	})
	if cDom != http.StatusCreated {
		t.Fatalf("domain create = %d, %s", cDom, rawDom)
	}
	listCode, listDom := doAdminWebhookJSONReq(t, http.MethodGet, baseURL+"/admin/webhooks/subscriptions", sessDom, "", nil)
	if listCode != http.StatusOK || strings.Contains(listDom, "Global Hook") || !strings.Contains(listDom, "Dom1 Hook") || strings.Contains(listDom, "whsec_") {
		t.Fatalf("unexpected domain list (%d): %s", listCode, listDom)
	}
}

func TestAdminWebhookRBACSSRFAndSecretRedaction(t *testing.T) {
	d := newWebhookAPIFakeDir()
	srv, ts := newWebhookTestServer(t, d)
	sessSys, csrfSys := makeObsAdminSession(t, srv, "sys@a.test", 1)
	sessRO, csrfRO := makeObsAdminSession(t, srv, "ro@a.test", 2)
	sessDom, csrfDom := makeObsAdminSession(t, srv, "dom@a.test", 3)

	stSSRF, bodySSRF := doAdminWebhookJSONReq(t, http.MethodPost, ts.URL+"/admin/webhooks/subscriptions", sessSys, csrfSys, map[string]any{
		"name": "SSRF", "scope_type": "global", "url": "http://127.0.0.1:9999/hook", "events": []string{"*"},
	})
	if stSSRF != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF internal URL, got %d (%s)", stSSRF, bodySSRF)
	}
	assertDomainAdminForbiddenWebhookCases(t, ts.URL, sessDom, csrfDom)

	codeNoCSRF, bodyNoCSRF := doAdminWebhookJSONReq(t, http.MethodPost, ts.URL+"/admin/webhooks/subscriptions", sessDom, "", map[string]any{
		"name": "Dom1", "scope_type": "domain", "domain_id": 1, "url": "https://hooks.example.com/dom1", "events": []string{"mail.*"},
	})
	if codeNoCSRF != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF, got %d (%s)", codeNoCSRF, bodyNoCSRF)
	}
	assertSystemAdminCreateAndDomainScoping(t, ts.URL, sessSys, csrfSys, sessDom, csrfDom)

	codeROList, rawROList := doAdminWebhookJSONReq(t, http.MethodGet, ts.URL+"/admin/webhooks/subscriptions", sessRO, "", nil)
	codeROWrite, rawROWrite := doAdminWebhookJSONReq(t, http.MethodPost, ts.URL+"/admin/webhooks/dispatch", sessRO, csrfRO, nil)
	if codeROList != http.StatusOK || codeROWrite != http.StatusForbidden {
		t.Fatalf("RO check failed: list=%d (%s) dispatch=%d (%s)", codeROList, rawROList, codeROWrite, rawROWrite)
	}
}

func assertDomainAdminForbiddenWebhookCases(t *testing.T, baseURL, sessDom, csrfDom string) {
	t.Helper()
	cases := []map[string]any{
		{"name": "Glob", "scope_type": "global", "url": "https://hooks.example.com/1", "events": []string{"*"}},
		{"name": "Int", "scope_type": "domain", "domain_id": 1, "url": "http://127.0.0.1:9999/h", "events": []string{"mail.*"}, "allow_internal": true},
		{"name": "OtherDom", "scope_type": "domain", "domain_id": 2, "url": "https://hooks.example.com/2", "events": []string{"mail.*"}},
	}
	for idx, payload := range cases {
		code, body := doAdminWebhookJSONReq(t, http.MethodPost, baseURL+"/admin/webhooks/subscriptions", sessDom, csrfDom, payload)
		if code != http.StatusForbidden {
			t.Fatalf("case %d: expected 403 for DomainAdmin, got %d (%s)", idx, code, body)
		}
	}
}

func mustCreateRotateTestAdminWebhook(t *testing.T, baseURL, sess, csrf, hookURL string, got *[]capturedAdminWebhook, mu *sync.Mutex) int64 {
	t.Helper()
	cCode, cRaw := doAdminWebhookJSONReq(t, http.MethodPost, baseURL+"/admin/webhooks/subscriptions", sess, csrf, map[string]any{
		"name": "Live", "scope_type": "domain", "domain_id": 1,
		"url": hookURL, "events": []string{"directory.user.*"}, "allow_internal": true,
	})
	if cCode != http.StatusCreated {
		t.Fatalf("create failed: %d %s", cCode, cRaw)
	}
	created := mustUnmarshalJSON[webhookCreateResponse](t, cRaw)
	subURL := baseURL + "/admin/webhooks/subscriptions/" + strconv.FormatInt(created.ID, 10)
	rCode, rRaw := doAdminWebhookJSONReq(t, http.MethodPost, subURL+"/rotate-secret", sess, csrf, map[string]any{"grace_hours": 12})
	if rCode != http.StatusOK {
		t.Fatalf("rotate failed: %d %s", rCode, rRaw)
	}
	rot := mustUnmarshalJSON[struct {
		Secret string `json:"secret"`
	}](t, rRaw)
	tCode, tRaw := doAdminWebhookJSONReq(t, http.MethodPost, subURL+"/test", sess, csrf, map[string]any{})
	if tCode != http.StatusOK {
		t.Fatalf("test webhook failed: %d %s", tCode, tRaw)
	}
	assertDualRotatedSignature(t, got, mu, created.Secret, rot.Secret)
	return created.ID
}

func mustDispatchExpect410PauseAndReplay(t *testing.T, d Directory, baseURL, sess, csrf string, subID int64, setStatus func(int)) {
	t.Helper()
	if _, err := d.EnqueueWebhookEvent(directory.WebhookEvent{
		EventType: directory.WebhookEventDirectoryUserCreated, DomainID: 1, DomainName: "a.test", Actor: "postmaster",
	}); err != nil {
		t.Fatal(err)
	}
	setStatus(http.StatusGone)
	dispCode, dispRaw := doAdminWebhookJSONReq(t, http.MethodPost, baseURL+"/admin/webhooks/dispatch", sess, csrf, map[string]any{})
	if dispCode != http.StatusOK {
		t.Fatalf("dispatch failed: %d %s", dispCode, dispRaw)
	}
	subAfter, found, gerr := d.GetWebhookSubscription(subID)
	if gerr != nil || !found || !subAfter.Paused {
		t.Fatalf("expected auto-pause on HTTP 410 Gone, got found=%v err=%v sub=%+v", found, gerr, subAfter)
	}
	setStatus(http.StatusOK)
	subURL := baseURL + "/admin/webhooks/subscriptions/" + strconv.FormatInt(subID, 10)
	resCode, resRaw := doAdminWebhookJSONReq(t, http.MethodPost, subURL+"/resume", sess, csrf, map[string]any{})
	repCode, repRaw := doAdminWebhookJSONReq(t, http.MethodPost, subURL+"/replay-dead-letters", sess, csrf, map[string]any{})
	if resCode != http.StatusOK || repCode != http.StatusOK || !strings.Contains(repRaw, `"replayed_count":1`) {
		t.Fatalf("resume=%d (%s) replay=%d (%s)", resCode, resRaw, repCode, repRaw)
	}
}

func TestAdminWebhookRotatePauseDispatch410AndReplay(t *testing.T) {
	d := newWebhookAPIFakeDir()
	srv, ts := newWebhookTestServer(t, d)
	sessSys, csrfSys := makeObsAdminSession(t, srv, "sys@a.test", 1)

	statusCode := http.StatusOK
	hookSrv, got, mu := startAdminWebhookSink(t, func() int { return statusCode })
	subID := mustCreateRotateTestAdminWebhook(t, ts.URL, sessSys, csrfSys, hookSrv.URL+"/hook", got, mu)
	mustDispatchExpect410PauseAndReplay(t, d, ts.URL, sessSys, csrfSys, subID, func(st int) { statusCode = st })

	disp2Code, disp2Raw := doAdminWebhookJSONReq(t, http.MethodPost, ts.URL+"/admin/webhooks/dispatch", sessSys, csrfSys, map[string]any{})
	if disp2Code != http.StatusOK {
		t.Fatalf("second dispatch failed: %d %s", disp2Code, disp2Raw)
	}
	dlCode, dlRaw := doAdminWebhookJSONReq(t, http.MethodGet, ts.URL+"/admin/webhooks/deliveries?status=delivered", sessSys, "", nil)
	if dlCode != http.StatusOK || !strings.Contains(dlRaw, directory.WebhookEventDirectoryUserCreated) {
		t.Fatalf("expected replayed delivery marked delivered (%d), got %s", dlCode, dlRaw)
	}
}

func assertDualRotatedSignature(t *testing.T, got *[]capturedAdminWebhook, mu *sync.Mutex, oldSec, newSec string) {
	t.Helper()
	mu.Lock()
	defer mu.Unlock()
	if len(*got) != 1 {
		t.Fatalf("expected 1 webhook call, got %d", len(*got))
	}
	capReq := (*got)[0]
	tsInt, err := strconv.ParseInt(capReq.ts, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	if !webhooks.VerifyStandardWebhook(newSec, capReq.id, tsInt, capReq.sig, capReq.raw, now, 300) {
		t.Fatalf("new secret verification failed")
	}
	if !webhooks.VerifyStandardWebhook(oldSec, capReq.id, tsInt, capReq.sig, capReq.raw, now, 300) {
		t.Fatalf("old secret grace verification failed")
	}
}

func TestAdminUIWebhooksPageAndActions(t *testing.T) {
	d := newWebhookAPIFakeDir()
	srv, ts := newWebhookTestServer(t, d)
	sessSys, csrfSys := makeObsAdminSession(t, srv, "sys@a.test", 1)

	req, err := http.NewRequest(http.MethodGet, ts.URL+"/admin/ui/webhooks", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessSys})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body := readRespBody(t, resp)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `id="webhooks-panel"`) {
		t.Fatalf("UI webhooks GET = %d, missing webhooks-panel", resp.StatusCode)
	}

	form := url.Values{
		"name":           {"UI Hook"},
		"scope_type":     {"domain"},
		"domain_id":      {"1"},
		"url":            {"https://hooks.example.com/ui"},
		"events":         {"mail.bounced"},
		"max_attempts":   {"5"},
		"enabled":        {"on"},
		"allow_internal": {},
	}
	postReq, err := http.NewRequest(http.MethodPost, ts.URL+"/admin/ui/webhooks/subscriptions", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postReq.Header.Set(csrfHeader, csrfSys)
	postReq.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessSys})
	postReq.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrfSys})
	postResp, err := http.DefaultClient.Do(postReq)
	if err != nil {
		t.Fatal(err)
	}
	postBody := readRespBody(t, postResp)
	if postResp.StatusCode != http.StatusOK || !strings.Contains(postBody, "whsec_") || !strings.Contains(postBody, "UI Hook") {
		t.Fatalf("UI POST create failed (%d): %s", postResp.StatusCode, postBody)
	}
}
