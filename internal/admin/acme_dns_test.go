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

func newMockACMEVerifyServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode webhook test body: %v", err)
			return
		}
		if body["action"] == "verify" {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.Error(w, "unexpected action", http.StatusBadRequest)
	}))
}

func TestACMEDNSProviderRESTAndRedaction(t *testing.T) {
	d := systemAdminDir()
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	webhookSrv := newMockACMEVerifyServer(t)
	defer webhookSrv.Close()

	createBody := `{
		"name":"wh-prod",
		"provider":"webhook",
		"is_default":true,
		"domain_patterns":["*.example.com"],
		"config":{"endpoint":` + quoteJSONString(webhookSrv.URL) + `,"allow_internal":"true"},
		"credentials":{"bearer_token":"super-secret-bearer"},
		"override_domain":"_acme-auth.delegate.example"
	}`
	resp := authedReq(t, ts, http.MethodPost, "/admin/tls/dns-providers", session, csrf, createBody)
	rawCreated := wantBody(t, resp, http.StatusCreated, "create dns provider")
	if strings.Contains(rawCreated, "super-secret-bearer") {
		t.Fatalf("API response leaked secret credential: %s", rawCreated)
	}
	var created directory.ACMEDNSProvider
	if err := json.Unmarshal([]byte(rawCreated), &created); err != nil {
		t.Fatal(err)
	}
	if !created.CredentialsSet || created.ID <= 0 {
		t.Fatalf("unexpected created provider: %+v", created)
	}

	testResp := authedReq(t, ts, http.MethodPost, "/admin/tls/dns-providers/"+itoa(created.ID)+"/test", session, csrf, "")
	testBody := wantBody(t, testResp, http.StatusOK, "test dns provider")
	if !strings.Contains(testBody, `"ok":true`) {
		t.Fatalf("expected live verify ok:true, got %s", testBody)
	}

	reconcileResp := authedReq(t, ts, http.MethodPost, "/admin/tls/acme/reconcile", session, csrf, "")
	reconcileBody := wantBody(t, reconcileResp, http.StatusOK, "reconcile acme")
	if !strings.Contains(reconcileBody, "requested_at") || d.tlsSettings == nil || d.tlsSettings.ACMEReconcileRequestedAt == 0 {
		t.Fatalf("expected reconcile timestamp saved, body=%s settings=%+v", reconcileBody, d.tlsSettings)
	}
}

func TestACMEDNSProviderPartialUpdatePreservesOverrideDomain(t *testing.T) {
	d := systemAdminDir()
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	webhookSrv := newMockACMEVerifyServer(t)
	defer webhookSrv.Close()

	createBody := `{"name":"wh-keep","provider":"webhook","config":{"endpoint":` + quoteJSONString(webhookSrv.URL) + `,"allow_internal":"true"},"credentials":{"bearer_token":"tok"},"override_domain":"_acme-auth.keep.example"}`
	resp := authedReq(t, ts, http.MethodPost, "/admin/tls/dns-providers", session, csrf, createBody)
	var created directory.ACMEDNSProvider
	if err := json.Unmarshal([]byte(wantBody(t, resp, http.StatusCreated, "create")), &created); err != nil {
		t.Fatal(err)
	}

	upd := authedReq(t, ts, http.MethodPut, "/admin/tls/dns-providers/"+itoa(created.ID), session, csrf, `{"config":{"endpoint":`+quoteJSONString(webhookSrv.URL+"/v2")+`,"allow_internal":"true"}}`)
	var updated directory.ACMEDNSProvider
	if err := json.Unmarshal([]byte(wantBody(t, upd, http.StatusOK, "partial update")), &updated); err != nil {
		t.Fatal(err)
	}
	if updated.OverrideDomain != "_acme-auth.keep.example" {
		t.Fatalf("expected override_domain preserved on partial update, got %q", updated.OverrideDomain)
	}

	clr := authedReq(t, ts, http.MethodPut, "/admin/tls/dns-providers/"+itoa(created.ID), session, csrf, `{"override_domain":""}`)
	var cleared directory.ACMEDNSProvider
	if err := json.Unmarshal([]byte(wantBody(t, clr, http.StatusOK, "clear override")), &cleared); err != nil {
		t.Fatal(err)
	}
	if cleared.OverrideDomain != "" {
		t.Fatalf("expected override_domain cleared when explicitly set empty, got %q", cleared.OverrideDomain)
	}
}

func TestACMEDNSProviderUIFormRedaction(t *testing.T) {
	d := systemAdminDir()
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	uiCreate := htmxPOST(t, ts, "/admin/ui/tls/dns-providers", session, csrf, url.Values{
		"name":             {"cf-ui"},
		"provider":         {"cloudflare"},
		"domain_patterns":  {"*.ui.example"},
		"credentials_json": {`{"api_token":"cf-ui-secret"}`},
	})
	uiBody := wantBody(t, uiCreate, http.StatusOK, "ui create dns provider")
	if !strings.Contains(uiBody, "cf-ui") || strings.Contains(uiBody, "cf-ui-secret") {
		t.Fatalf("UI render mismatch or secret leak: %s", uiBody)
	}
}

func TestACMEDNSAuthorizationAndDomainBinding(t *testing.T) {
	d := systemAdminDir()
	domID := int64(1)
	d.domains = []directory.DomainInfo{{ID: domID, Name: "bind.test", Status: 0}}
	provID, err := d.CreateACMEDNSProvider(directory.ACMEDNSProvider{
		Name: "def-cf", Provider: directory.ACMEDNSProviderCloudflare, Enabled: true,
		Credentials: map[string]string{"api_token": "tok"},
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := adminServer(t, d)
	sysSess, sysCSRF := loginCookies(t, ts)

	bindResp := authedReq(t, ts, http.MethodPut, "/admin/domains/"+itoa(domID)+"/acme-dns", sysSess, sysCSRF,
		`{"acme_dns_provider_id":`+itoa(provID)+`,"acme_wildcard":true}`)
	wantStatus(t, bindResp, http.StatusOK, "bind domain acme dns")

	roDir := &fakeDir{
		authOK: true, uid: 9,
		perms:            []directory.Permission{{Name: directory.PermSystemAdminRO}},
		acmeDNSProviders: d.acmeDNSProviders,
	}
	roTS := adminServer(t, roDir)
	roSess, roCSRF := loginCookies(t, roTS)
	wantStatus(t, authedGET(t, roTS, "/admin/tls/settings", roSess), http.StatusOK, "ro read tls settings")
	wantStatus(t, authedGET(t, roTS, "/admin/tls/dns-providers", roSess), http.StatusOK, "ro read dns providers")
	wantStatus(t, authedReq(t, roTS, http.MethodPost, "/admin/tls/acme/reconcile", roSess, roCSRF, ""), http.StatusForbidden, "ro reconcile forbidden")
	wantStatus(t, authedReq(t, roTS, http.MethodPost, "/admin/tls/dns-providers", roSess, roCSRF, `{}`), http.StatusForbidden, "ro create forbidden")
}

func quoteJSONString(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		return `""`
	}
	return string(b)
}
