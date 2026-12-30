package main

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/directory"
)

type fakeTransportStore struct {
	settings directory.TransportSecuritySettings
	reports  []directory.BrowserSecurityReport
}

func (f *fakeTransportStore) GetTransportSecuritySettings() (directory.TransportSecuritySettings, bool, error) {
	return f.settings, true, nil
}
func (f *fakeTransportStore) ListActiveECHKeys() ([]directory.ECHKey, error) {
	return []directory.ECHKey{}, nil
}
func (f *fakeTransportStore) RecordBrowserSecurityReport(r directory.BrowserSecurityReport) error {
	f.reports = append(f.reports, r)
	return nil
}
func (f *fakeTransportStore) PruneBrowserSecurityReports(int64) (int64, error) { return 0, nil }
func (f *fakeTransportStore) ListDomains() ([]directory.DomainInfo, error) {
	return []directory.DomainInfo{{ID: 1, Name: "example.test", Status: 0}}, nil
}

func TestGatewayTransportHeadersAndReports(t *testing.T) {
	// Source: HTTP/3 Alt-Svc toggle, Reporting-Endpoints, NEL, and report endpoint validation.
	store := &fakeTransportStore{
		settings: directory.TransportSecuritySettings{
			HTTP3Enabled:        true,
			CSPReportEnabled:    true,
			NELEnabled:          true,
			NELMaxAge:           3600,
			NELFailureFraction:  1.0,
			ReportRetentionDays: 30,
		},
	}
	ctrl := newTransportSecurityController(store, nil, nil, "mail.example.test", "admin.example.test", ":443", nil)
	ctrl.poll(false)

	backend := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
		w.WriteHeader(http.StatusOK)
	})
	h := ctrl.wrapHandler(backend)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://mail.example.test/", nil))
	if got := rec.Header().Get("Alt-Svc"); got != `h3=":443"; ma=86400` {
		t.Fatalf("Alt-Svc = %q, want h3=:443", got)
	}
	if !strings.Contains(rec.Header().Get("Reporting-Endpoints"), "hermex-csp=") || !strings.Contains(rec.Header().Get("Content-Security-Policy"), "report-to hermex-csp") {
		t.Fatalf("missing Reporting-Endpoints or report-to: %+v", rec.Header())
	}
	if !strings.Contains(rec.Header().Get("NEL"), `"report_to":"hermex-nel"`) {
		t.Fatalf("missing NEL header: %q", rec.Header().Get("NEL"))
	}

	assertReportEndpointValidation(t, h, store)
}

func assertReportEndpointValidation(t *testing.T, h http.Handler, store *fakeTransportStore) {
	t.Helper()
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "https://mail.example.test/_reports/csp", nil))
	if getRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /_reports/csp = %d, want 405", getRec.Code)
	}
	badHost := httptest.NewRequest(http.MethodPost, "https://evil.test/_reports/csp", strings.NewReader(`{}`))
	badHost.Header.Set("Content-Type", "application/json")
	bhRec := httptest.NewRecorder()
	h.ServeHTTP(bhRec, badHost)
	if bhRec.Code != http.StatusForbidden {
		t.Fatalf("spoofed host = %d, want 403", bhRec.Code)
	}
	badCT := httptest.NewRequest(http.MethodPost, "https://mail.example.test/_reports/csp", strings.NewReader(`{}`))
	badCT.Header.Set("Content-Type", "text/plain")
	ctRec := httptest.NewRecorder()
	h.ServeHTTP(ctRec, badCT)
	if ctRec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("bad content-type = %d, want 415", ctRec.Code)
	}
	okReq := httptest.NewRequest(http.MethodPost, "https://mail.example.test/_reports/csp", strings.NewReader(`{"csp-report":{"document-uri":"https://mail.example.test/?tok=1","blocked-uri":"inline","effective-directive":"script-src"}}`))
	okReq.Header.Set("Content-Type", "application/csp-report")
	okRec := httptest.NewRecorder()
	h.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusNoContent || len(store.reports) != 1 || strings.Contains(store.reports[0].DocumentURI, "tok=1") {
		t.Fatalf("valid CSP report failed: code=%d reports=%+v", okRec.Code, store.reports)
	}
}

func TestHTTP3TLSConfigPreservesECHCallback(t *testing.T) {
	// Source: Go crypto/tls reads GetEncryptedClientHelloKeys prior to GetConfigForClient.
	called := false
	src := &tls.Config{
		GetEncryptedClientHelloKeys: func(*tls.ClientHelloInfo) ([]tls.EncryptedClientHelloKey, error) {
			called = true
			return nil, nil
		},
	}
	h3TLS := buildHTTP3TLSConfig(src)
	if h3TLS.GetEncryptedClientHelloKeys == nil {
		t.Fatal("HTTP/3 tls.Config dropped GetEncryptedClientHelloKeys")
	}
	if _, err := h3TLS.GetEncryptedClientHelloKeys(nil); err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("HTTP/3 tls.Config did not invoke underlying GetEncryptedClientHelloKeys")
	}
}
