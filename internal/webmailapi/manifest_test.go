package webmailapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func getManifestReq(srv *Server, host, forwardedHost string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/manifest.webmanifest", nil)
	if host != "" {
		req.Host = host
	}
	if forwardedHost != "" {
		req.Header.Set("X-Forwarded-Host", forwardedHost)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func decodeManifest(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("manifest invalid json: %v (%s)", err, rec.Body.String())
	}
	return out
}

func assertManifestIcon(t *testing.T, icons []any, wantSrc, wantPurpose string) {
	t.Helper()
	for _, raw := range icons {
		item, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if item["src"] == wantSrc && (wantPurpose == "" || item["purpose"] == wantPurpose) {
			return
		}
	}
	t.Errorf("icons missing src=%q purpose=%q in %v", wantSrc, wantPurpose, icons)
}

func TestManifestDefaultAndHeaders(t *testing.T) {
	srv := NewServer(directory.StaticAccounts{}, directory.StaticAccounts{}, nil, "mail.hermex.test", []byte("s"), "", false)
	rec := getManifestReq(srv, "mail.hermex.test", "")
	wantStatus(t, "manifest", rec, http.StatusOK)

	assertDefaultManifestHeaders(t, rec)
	assertDefaultManifestPayload(t, rec)

	brandRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(brandRec, httptest.NewRequest(http.MethodGet, "/api/v1/branding", nil))
	if cc := brandRec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("/api/v1/branding Cache-Control = %q, want no-store", cc)
	}
}

func assertDefaultManifestHeaders(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "application/manifest+json") {
		t.Errorf("Content-Type = %q, want application/manifest+json", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-cache" {
		t.Errorf("Cache-Control = %q, want no-cache", cc)
	}
	if vary := rec.Header().Get("Vary"); !strings.Contains(vary, "Host") {
		t.Errorf("Vary = %q, want Host", vary)
	}
	if xcto := rec.Header().Get("X-Content-Type-Options"); xcto != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", xcto)
	}
}

func assertDefaultManifestPayload(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	m := decodeManifest(t, rec)
	if m["name"] != "hermEX Webmail" || m["short_name"] != "hermEX" {
		t.Errorf("unexpected default name/short_name: %v / %v", m["name"], m["short_name"])
	}
	if m["start_url"] != "/" || m["scope"] != "/" || m["display"] != "standalone" {
		t.Errorf("unexpected PWA launch fields: start_url=%v scope=%v display=%v", m["start_url"], m["scope"], m["display"])
	}
	if m["theme_color"] != "#4f46e5" || m["background_color"] != "#ffffff" {
		t.Errorf("unexpected colors: theme=%v bg=%v", m["theme_color"], m["background_color"])
	}
	icons, ok := m["icons"].([]any)
	if !ok {
		t.Fatalf("icons missing or not slice: %T", m["icons"])
	}
	assertManifestIcon(t, icons, "/favicon.svg", "any")
	assertManifestIcon(t, icons, "/pwa-192.png", "any")
	assertManifestIcon(t, icons, "/pwa-512.png", "any")
	assertManifestIcon(t, icons, "/pwa-maskable-512.png", "maskable")
}

func TestManifestTenantBrandingAndSubdomain(t *testing.T) {
	auth := brandingAuth{
		StaticAccounts: directory.StaticAccounts{},
		branding: map[string]directory.DomainBranding{
			"acme.test": {AppName: "Acme Mail", PrimaryColor: "#123abc"},
		},
	}
	srv := NewServer(auth, directory.StaticAccounts{}, nil, "mail.hermex.test", []byte("s"), "", false)

	for _, host := range []string{"acme.test", "mail.acme.test:8443"} {
		rec := getManifestReq(srv, host, "")
		wantStatus(t, "tenant manifest", rec, http.StatusOK)
		m := decodeManifest(t, rec)
		if m["name"] != "Acme Mail" || m["theme_color"] != "#123abc" {
			t.Errorf("host %q got name=%v theme=%v, want Acme Mail / #123abc", host, m["name"], m["theme_color"])
		}
	}

	other := decodeManifest(t, getManifestReq(srv, "other.test", ""))
	if other["name"] != "hermEX Webmail" || other["theme_color"] != "#4f46e5" {
		t.Errorf("other.test got %v/%v, want default branding", other["name"], other["theme_color"])
	}
}

func TestManifestHostileInputsAndLookupFailure(t *testing.T) {
	auth := brandingAuth{
		StaticAccounts: directory.StaticAccounts{},
		branding: map[string]directory.DomainBranding{
			"acme.test":    {AppName: "Acme Mail", PrimaryColor: "#ff0000"},
			"badcolor.biz": {AppName: "BadColor", PrimaryColor: "javascript:alert(1)"},
			"shorthex.biz": {AppName: "ShortHex", PrimaryColor: "#abc"},
		},
	}
	srv := NewServer(auth, directory.StaticAccounts{}, nil, "mail.hermex.test", []byte("s"), "", false)

	// Spoofed X-Forwarded-Host must never hijack tenant branding.
	spoof := decodeManifest(t, getManifestReq(srv, "other.test", "acme.test"))
	if spoof["name"] != "hermEX Webmail" {
		t.Errorf("X-Forwarded-Host spoof succeeded: %v", spoof["name"])
	}

	// Look-alike hosts must receive the default branding.
	for _, host := range []string{"evilacme.test", "acme.test.evil", ""} {
		m := decodeManifest(t, getManifestReq(srv, host, ""))
		if m["name"] != "hermEX Webmail" {
			t.Errorf("lookalike host %q leaked branding: %v", host, m["name"])
		}
	}

	// Hostile non-hex color must fall back to safe default color while keeping valid short hex.
	bad := decodeManifest(t, getManifestReq(srv, "badcolor.biz", ""))
	if bad["theme_color"] != "#4f46e5" {
		t.Errorf("hostile color accepted: %v", bad["theme_color"])
	}
	short := decodeManifest(t, getManifestReq(srv, "shorthex.biz", ""))
	if short["theme_color"] != "#abc" {
		t.Errorf("valid 3-digit hex rejected: %v", short["theme_color"])
	}

	sink := withSink(t)
	failSrv := NewServer(failingBranding{directory.StaticAccounts{}}, directory.StaticAccounts{}, nil, "mail.hermex.test", []byte("s"), "", false)
	failRec := getManifestReq(failSrv, "acme.test", "")
	wantStatus(t, "failing lookup manifest", failRec, http.StatusOK)
	failM := decodeManifest(t, failRec)
	if failM["name"] != "hermEX Webmail" {
		t.Errorf("lookup failure got %v, want default", failM["name"])
	}
	if !sinkHasEvent(sink, "branding-lookup") {
		t.Error("expected branding-lookup failure to be logged")
	}
}

func sinkHasEvent(sink *errSink, event string) bool {
	rec, ok := sink.find(event)
	return ok && rec.Fields["op"] == event
}
