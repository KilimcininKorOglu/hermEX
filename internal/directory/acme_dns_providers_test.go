package directory

import (
	"strings"
	"testing"
)

func setupACMEDNS(t *testing.T) *SQLDirectory {
	t.Helper()
	db := openTestDB(t)
	d := NewSQL(db)
	mustNoErr(t, "ensure schema", d.EnsureSchema())
	cleanTables(t, db)
	d.SetKeySecret([]byte("acme-dns01-test-key-secret-material"))
	return d
}

// TestACMEDNSProviderCRUDAndEncryption verifies encrypted storage of credentials,
// single default uniqueness, credential preservation on metadata update, and cleanup.
func TestACMEDNSProviderCRUDAndEncryption(t *testing.T) {
	d := setupACMEDNS(t)

	id1, err := d.CreateACMEDNSProvider(ACMEDNSProvider{
		Name:           "cf-prod",
		Provider:       ACMEDNSProviderCloudflare,
		IsDefault:      true,
		Enabled:        true,
		DomainPatterns: []string{"*.Example.COM"},
		Credentials:    map[string]string{"api_token": "cf-secret-token-123"},
		OverrideDomain: "_acme-challenge.auth.example.net.",
		TTLSeconds:     60,
	})
	mustNoErr(t, "create cf provider", err)

	var rawEnc string
	mustNoErr(t, "read raw credentials_enc",
		d.db.QueryRow(`SELECT credentials_enc FROM acme_dns_providers WHERE id = ?`, id1).Scan(&rawEnc))
	if !strings.HasPrefix(rawEnc, wrapPrefix) || strings.Contains(rawEnc, "cf-secret-token-123") {
		t.Fatalf("credentials must be wrapped at rest, got %q", rawEnc)
	}

	got, ok, err := d.GetACMEDNSProvider(id1)
	mustNoErr(t, "get cf provider", err)
	wantEq(t, "found cf provider", ok, true)
	wantEq(t, "normalized override domain", got.OverrideDomain, "_acme-challenge.auth.example.net")
	wantEq(t, "normalized pattern", got.DomainPatterns[0], "*.example.com")
	wantEq(t, "unwrapped token", got.Credentials["api_token"], "cf-secret-token-123")

	// Updating metadata with empty Credentials keeps stored credentials intact.
	got.TTLSeconds = 90
	got.Credentials = nil
	updated, err := d.UpdateACMEDNSProvider(got, false)
	mustNoErr(t, "update cf provider", err)
	wantEq(t, "updated flag", updated, true)

	gotAfter, ok, err := d.GetACMEDNSProvider(id1)
	mustNoErr(t, "re-read cf provider", err)
	wantEq(t, "found after update", ok, true)
	wantEq(t, "updated ttl", gotAfter.TTLSeconds, 90)
	wantEq(t, "preserved token", gotAfter.Credentials["api_token"], "cf-secret-token-123")

	// Second default provider clears is_default on the first.
	id2, err := d.CreateACMEDNSProvider(ACMEDNSProvider{
		Name:        "pdns-default",
		Provider:    ACMEDNSProviderPowerDNS,
		IsDefault:   true,
		Enabled:     true,
		Config:      map[string]string{"server_url": "https://dns.example.org:8081"},
		Credentials: map[string]string{"api_key": "pdns-key"},
	})
	mustNoErr(t, "create pdns provider", err)

	p1, _, err := d.GetACMEDNSProvider(id1)
	mustNoErr(t, "get p1", err)
	p2, _, err := d.GetACMEDNSProvider(id2)
	mustNoErr(t, "get p2", err)
	wantEq(t, "p1 no longer default", p1.IsDefault, false)
	wantEq(t, "p2 is default", p2.IsDefault, true)

	mustNoErr(t, "record test result", d.RecordACMEDNSProviderTest(id2, true, ""))
	p2, _, err = d.GetACMEDNSProvider(id2)
	mustNoErr(t, "get p2 after test", err)
	wantEq(t, "last_test_ok", p2.LastTestOK, true)

	delOK, err := d.DeleteACMEDNSProvider(id2)
	mustNoErr(t, "delete pdns provider", err)
	wantEq(t, "deleted pdns provider", delOK, true)
}

// TestACMEDNSProviderValidationRejectsBadAndSSRF ensures invalid provider fields
// and private/http webhook or API endpoints are rejected unless allow_internal=true.
func TestACMEDNSProviderValidationRejectsBadAndSSRF(t *testing.T) {
	d := setupACMEDNS(t)
	badCases := map[string]ACMEDNSProvider{
		"unknown provider": {Name: "x", Provider: "unknown", Enabled: true},
		"missing cf token": {Name: "cf", Provider: ACMEDNSProviderCloudflare, Enabled: true},
		"ssrf webhook": {
			Name: "wh", Provider: ACMEDNSProviderWebhook, Enabled: true,
			Config: map[string]string{"endpoint": "http://127.0.0.1:8080/hook"},
		},
		"ssrf powerdns": {
			Name: "pdns", Provider: ACMEDNSProviderPowerDNS, Enabled: true,
			Config:      map[string]string{"server_url": "https://169.254.169.254/api"},
			Credentials: map[string]string{"api_key": "k"},
		},
		"bad rfc2136 tsig": {
			Name: "bind", Provider: ACMEDNSProviderRFC2136, Enabled: true,
			Config:      map[string]string{"server": "192.0.2.10:53", "tsig_key_name": "acme.key."},
			Credentials: map[string]string{"tsig_secret": "!!!not-base64!!!"},
		},
	}
	for name, bad := range badCases {
		if _, err := d.CreateACMEDNSProvider(bad); err == nil {
			t.Errorf("%s: expected validation error, got nil", name)
		}
	}
}

// TestACMEDNSResolutionPrecedence checks explicit domain binding > specific pattern > default.
func TestACMEDNSResolutionPrecedence(t *testing.T) {
	d := setupACMEDNS(t)

	defID, err := d.CreateACMEDNSProvider(ACMEDNSProvider{
		Name: "default-cf", Provider: ACMEDNSProviderCloudflare, IsDefault: true, Enabled: true,
		Credentials: map[string]string{"api_token": "tok-def"},
	})
	mustNoErr(t, "create default", err)

	patID, err := d.CreateACMEDNSProvider(ACMEDNSProvider{
		Name: "pat-do", Provider: ACMEDNSProviderDigitalOcean, Enabled: true,
		DomainPatterns: []string{"*.pattern.test"},
		Credentials:    map[string]string{"api_token": "tok-pat"},
	})
	mustNoErr(t, "create pattern", err)

	expID, err := d.CreateACMEDNSProvider(ACMEDNSProvider{
		Name: "explicit-hetzner", Provider: ACMEDNSProviderHetzner, Enabled: true,
		Credentials: map[string]string{"api_token": "tok-exp"},
	})
	mustNoErr(t, "create explicit", err)

	domExp, err := d.CreateDomain("explicit.test", t.TempDir())
	mustNoErr(t, "create explicit domain", err)
	domPat, err := d.CreateDomain("pattern.test", t.TempDir())
	mustNoErr(t, "create pattern domain", err)
	domDef, err := d.CreateDomain("fallback.test", t.TempDir())
	mustNoErr(t, "create fallback domain", err)

	wildOn := true
	ok, err := d.SetDomainACMEDNS(domExp, &expID, &wildOn)
	mustNoErr(t, "bind explicit domain", err)
	wantEq(t, "bound domain exists", ok, true)

	dd, found, err := d.GetDomain(domExp)
	mustNoErr(t, "get bound domain", err)
	wantEq(t, "found bound domain", found, true)
	if dd.ACMEDNSProviderID == nil || *dd.ACMEDNSProviderID != expID {
		t.Fatalf("ACMEDNSProviderID = %v, want %d", dd.ACMEDNSProviderID, expID)
	}
	if dd.ACMEWildcard == nil || !*dd.ACMEWildcard {
		t.Fatalf("ACMEWildcard = %v, want true", dd.ACMEWildcard)
	}
	if domPat == 0 || domDef == 0 || patID == 0 || defID == 0 {
		t.Fatal("unexpected zero id")
	}

	assertResolved := func(name string, wantID int64) {
		t.Helper()
		p, ok, rErr := d.ResolveACMEDNSProviderForName(name)
		mustNoErr(t, "resolve "+name, rErr)
		wantEq(t, "resolved "+name, ok, true)
		wantEq(t, "provider id "+name, p.ID, wantID)
	}
	assertResolved("*.explicit.test", expID)
	assertResolved("mail.explicit.test", expID)
	assertResolved("*.pattern.test", patID)
	assertResolved("*.fallback.test", defID)
}

func TestACMEDNSOverrideDomainValidation(t *testing.T) {
	valid := []string{
		"_acme-auth.e2e.hermesdns.com",
		"_acme-challenge.delegate.example",
		"sub._acme-challenge.example.com",
		"auth.example.com",
	}
	for _, dom := range valid {
		if !validACMEOverrideDomain(dom) {
			t.Errorf("validACMEOverrideDomain(%q) = false, want true", dom)
		}
	}
	invalid := []string{
		"",
		"_bad",
		"foo._tld",
		"-bad.example.com",
		"bad-.example.com",
		"a..b.example.com",
		"_.example.com",
		"bad host.example.com",
	}
	for _, dom := range invalid {
		if validACMEOverrideDomain(dom) {
			t.Errorf("validACMEOverrideDomain(%q) = true, want false", dom)
		}
	}
}
