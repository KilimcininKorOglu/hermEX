package webmailapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/buildinfo"
	"hermex/internal/directory"
)

// brandingAuth is a test authenticator (a StaticAccounts that also answers
// GetDomainBranding) so handleBranding can resolve per-domain branding.
type brandingAuth struct {
	directory.StaticAccounts
	branding map[string]directory.DomainBranding
}

func (b brandingAuth) GetDomainBranding(domain string) (directory.DomainBranding, bool, error) {
	d, ok := b.branding[domain]
	return d, ok, nil
}

// TestHandleBrandingPerDomain proves the unauthenticated branding endpoint serves a
// domain's own login branding when set, resolves an accessed subdomain host to its
// parent domain's branding, and serves the global default for an unknown host, so
// each tenant brands its own login screen by the address-bar hostname.
func TestHandleBrandingPerDomain(t *testing.T) {
	auth := brandingAuth{
		StaticAccounts: directory.StaticAccounts{},
		branding: map[string]directory.DomainBranding{
			"acme.test": {AppName: "Acme Mail", PrimaryColor: "#ff0000"},
		},
	}
	srv := NewServer(auth, directory.StaticAccounts{}, nil, "mail.hermex.test", []byte("s"), "", false)
	get := func(domain string) map[string]any {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/branding?domain="+domain, nil)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("branding(%q) bad json: %v", domain, err)
		}
		return out
	}
	if b := get("acme.test"); b["app_name"] != "Acme Mail" || b["primary_color"] != "#ff0000" {
		t.Errorf("acme branding = %v, want Acme Mail / #ff0000", b)
	}
	// An accessed hostname like mail.acme.test resolves to the acme.test domain.
	if b := get("mail.acme.test"); b["app_name"] != "Acme Mail" {
		t.Errorf("subdomain host app_name = %v, want Acme Mail (resolved to acme.test)", b["app_name"])
	}
	if b := get("other.test"); b["app_name"] != "hermEX" {
		t.Errorf("unknown-host app_name = %v, want the hermEX default", b["app_name"])
	}
	// A look-alike that only ends in the tenant's name, an empty host, a
	// path-like value and a domain whose parent is the tenant's sibling get
	// the default, never the tenant's branding.
	for _, d := range []string{"evilacme.test", "", "..%2Facme.test", "acme.test.evil"} {
		if b := get(d); b["app_name"] != "hermEX" {
			t.Errorf("branding(%q) app_name = %v, want the hermEX default", d, b["app_name"])
		}
	}
	// The login page shows no tagline, so none is served, default or branded.
	for _, domain := range []string{"acme.test", "other.test"} {
		if v, ok := get(domain)["tagline"]; ok {
			t.Errorf("branding(%q) serves a tagline %v", domain, v)
		}
	}
}

// failingBranding is a directory whose branding lookup fails.
type failingBranding struct{ directory.StaticAccounts }

func (failingBranding) GetDomainBranding(string) (directory.DomainBranding, bool, error) {
	return directory.DomainBranding{}, false, errors.New("directory unreachable")
}

// TestABrandingLookupFailureIsRecorded: the login page still renders with the
// default, but the failed lookup is recorded instead of looking like an
// unbranded tenant.
func TestABrandingLookupFailureIsRecorded(t *testing.T) {
	sink := withSink(t)
	srv := NewServer(failingBranding{directory.StaticAccounts{}}, directory.StaticAccounts{}, nil, "mail.hermex.test", []byte("s"), "", false)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/branding?domain=acme.test", nil))
	wantStatus(t, "branding", rec, http.StatusOK)
	if _, ok := sink.find("branding-lookup"); !ok {
		t.Error("the failed branding lookup was not recorded")
	}
}

// TestBrandingCarriesTheBuildStamp proves the login footer gets a real version to
// render, and that a tenant cannot overwrite it with a version it is not running.
func TestBrandingCarriesTheBuildStamp(t *testing.T) {
	oldCommit, oldSemVer, oldTagged := buildinfo.Commit, buildinfo.SemVer, buildinfo.Tagged
	buildinfo.Commit, buildinfo.SemVer, buildinfo.Tagged = "abc1234", "0.1.0", "true"
	defer func() { buildinfo.Commit, buildinfo.SemVer, buildinfo.Tagged = oldCommit, oldSemVer, oldTagged }()

	auth := brandingAuth{
		StaticAccounts: directory.StaticAccounts{},
		branding: map[string]directory.DomainBranding{
			"acme.test": {AppName: "Acme Mail", FooterText: "Acme"},
		},
	}
	srv := NewServer(auth, directory.StaticAccounts{}, nil, "mail.hermex.test", []byte("s"), "", false)
	get := func(domain string) map[string]any {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/branding?domain="+domain, nil)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("branding(%q) bad json: %v", domain, err)
		}
		return out
	}
	// A domain that customized nothing still gets the stamp, since the footer
	// renders it for every tenant.
	if b := get("other.test"); b["version"] != "0.1.0 (abc1234)" {
		t.Errorf("default version = %v, want the build stamp", b["version"])
	}
	// A branded domain gets its own footer text and the same stamp.
	b := get("acme.test")
	if b["footer_text"] != "Acme" {
		t.Errorf("footer_text = %v, want the tenant value", b["footer_text"])
	}
	if b["version"] != "0.1.0 (abc1234)" {
		t.Errorf("branded version = %v, want the build stamp, not a tenant value", b["version"])
	}
}

type fullBrandingAuth struct {
	directory.StaticAccounts
	eff   map[string]directory.DomainBranding
	asset map[string]directory.BrandingAsset
}

func (f fullBrandingAuth) GetEffectiveDomainBranding(domain string) (directory.DomainBranding, bool, error) {
	b, ok := f.eff[domain]
	return b, ok, nil
}

func (f fullBrandingAuth) GetBrandingAsset(scope string, id int64, kind string) (directory.BrandingAsset, bool, error) {
	a, ok := f.asset[scope+":"+kind]
	return a, ok && id > 0, nil
}

func TestHandleBrandingExtendedAndAssetSandbox(t *testing.T) {
	svg := []byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`)
	auth := fullBrandingAuth{
		StaticAccounts: directory.StaticAccounts{},
		eff: map[string]directory.DomainBranding{
			"acme.test": {
				AppName:         "Acme Mail",
				PrimaryColor:    "#112233",
				AccentColor:     "#2255aa",
				BorderColor:     "#cbd5e1",
				ButtonTextColor: "#ffffff",
				BorderRadius:    "lg",
				FontFamily:      "inter",
				LogoAlign:       "center",
				LoginLayout:     "centered",
				LogoSize:        "lg",
				SidebarLogoMode: "logo-only",
				FaviconURL:      "/api/v1/branding/assets/domain/1/favicon?v=abcdef123456",
				PrivacyURL:      "https://acme.test/privacy",
				TermsURL:        "https://acme.test/terms",
			},
		},
		asset: map[string]directory.BrandingAsset{
			"domain:logo": {
				ScopeType:   directory.BrandingScopeDomain,
				ScopeID:     1,
				Kind:        directory.BrandingAssetLogo,
				ContentType: "image/svg+xml",
				Data:        svg,
				SHA256:      "abcdef1234567890abcdef1234567890",
			},
		},
	}
	srv := NewServer(auth, directory.StaticAccounts{}, nil, "mail.hermex.test", []byte("s"), "", false)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/branding?domain=mail.acme.test", nil))
	wantStatus(t, "extended branding", rec, http.StatusOK)
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode branding: %v", err)
	}
	if out["privacy_url"] != "https://acme.test/privacy" || out["accent_color"] != "#2255aa" || out["border_radius"] != "lg" || out["login_layout"] != "centered" || out["sidebar_logo_mode"] != "logo-only" {
		t.Fatalf("unexpected extended branding: %+v", out)
	}
	if _, hasDraft := out["draft"]; hasDraft {
		t.Fatalf("public branding endpoint must never expose draft: %+v", out)
	}

	assetRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(assetRec, httptest.NewRequest(http.MethodGet, "/api/v1/branding/assets/domain/1/logo", nil))
	wantStatus(t, "asset ok", assetRec, http.StatusOK)
	if csp := assetRec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "sandbox") {
		t.Fatalf("expected sandbox CSP on SVG asset, got %q", csp)
	}
	etag := assetRec.Header().Get("ETag")
	notModReq := httptest.NewRequest(http.MethodGet, "/api/v1/branding/assets/domain/1/logo", nil)
	notModReq.Header.Set("If-None-Match", etag)
	notModRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(notModRec, notModReq)
	wantStatus(t, "asset 304", notModRec, http.StatusNotModified)

	badRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badRec, httptest.NewRequest(http.MethodGet, "/api/v1/branding/assets/bad/1/logo", nil))
	wantStatus(t, "invalid asset scope", badRec, http.StatusNotFound)
}
