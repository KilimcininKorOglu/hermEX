package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func newMobilePushTestEnv(t *testing.T, perms []directory.Permission) (*fakeDir, *httptest.Server, string, string) {
	t.Helper()
	d := &fakeDir{
		authOK: true,
		uid:    1,
		perms:  perms,
		domains: []directory.DomainInfo{
			{ID: 1, Name: "alpha.test"},
			{ID: 2, Name: "beta.test"},
		},
		domainDetail: directory.DomainDetail{ID: 1, Name: "alpha.test"},
		mobilePushDevs: map[int64]directory.MobilePushDevice{
			10: {ID: 10, DomainID: 1, Username: "alice@alpha.test", Provider: directory.MobilePushProviderUnifiedPush, DeviceToken: "https://ntfy.example.com/a", Status: directory.MobilePushDeviceActive, Active: true},
			20: {ID: 20, DomainID: 2, Username: "bob@beta.test", Provider: directory.MobilePushProviderAPNs, DeviceToken: "0123456789abcdef", Status: directory.MobilePushDeviceInvalid, Active: false},
		},
	}
	srv := NewServer(d, fakePaths{root: t.TempDir()}, []byte("test-secret-0123456789abcdef"))
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	sess, csrf := loginCookies(t, ts)
	return d, ts, sess, csrf
}

func TestMobilePushAdminRBACSecretMaskingAndUI(t *testing.T) {
	_, domTS, domSess, domCSRF := newMobilePushTestEnv(t, []directory.Permission{{Name: directory.PermDomainAdmin, Params: "1"}})
	wantBody(t, declHTTP(t, domTS, http.MethodPut, "/admin/mobile-push/config", domSess, domCSRF, map[string]any{
		"scope_type": "global",
		"enabled":    true,
	}), http.StatusForbidden, "domain admin global config write forbidden")
	wantBody(t, declHTTP(t, domTS, http.MethodDelete, "/admin/mobile-push/devices/20", domSess, domCSRF, nil), http.StatusForbidden, "cross-domain device delete forbidden")

	_, sysTS, sysSess, sysCSRF := newMobilePushTestEnv(t, []directory.Permission{{Name: directory.PermSystemAdmin}})
	savedBody := wantBody(t, declHTTP(t, sysTS, http.MethodPut, "/admin/mobile-push/config", sysSess, sysCSRF, map[string]any{
		"scope_type":           "global",
		"enabled":              true,
		"apns_enabled":         true,
		"apns_private_key_pem": "-----BEGIN " + "PRIVATE KEY-----\nDUMMY_UNIT_TEST_VALUE\n-----END " + "PRIVATE KEY-----",
	}), http.StatusOK, "system admin global config save")
	if strings.Contains(savedBody, "DUMMY_UNIT_TEST_VALUE") {
		t.Fatalf("expected redacted secret in response: %s", savedBody)
	}

	pruneBody := wantBody(t, declHTTP(t, sysTS, http.MethodPost, "/admin/mobile-push/prune-dead", sysSess, sysCSRF, nil), http.StatusOK, "prune dead devices")
	if !strings.Contains(pruneBody, `"pruned":1`) {
		t.Fatalf("expected pruned=1, got %s", pruneBody)
	}

	uiBody := wantBody(t, declHTTP(t, sysTS, http.MethodGet, "/admin/ui/mobile-push", sysSess, sysCSRF, nil), http.StatusOK, "render mobile push UI")
	if !strings.Contains(uiBody, "mobile-push-panel") {
		t.Fatalf("expected mobile-push-panel in UI HTML")
	}
}
