package directory

import (
	"slices"
	"testing"
)

func TestPrivacyProxySettingsValidation(t *testing.T) {
	def := DefaultPrivacyProxySettings()
	if err := ValidatePrivacyProxySettings(def); err != nil {
		t.Fatalf("default settings invalid: %v", err)
	}
	assertPrivacyScalarBounds(t, def)
	badDomain := def
	badDomain.CustomBlockDomains = []string{"https://evil.example/pixel"}
	if err := ValidatePrivacyProxySettings(badDomain); err == nil {
		t.Fatal("expected rejection for URL in custom_block_domains")
	}
	tooMany := def
	tooMany.CustomAllowDomains = make([]string, MaxPrivacyCustomDomains+1)
	for i := range tooMany.CustomAllowDomains {
		tooMany.CustomAllowDomains[i] = "example.com"
	}
	if err := ValidatePrivacyProxySettings(tooMany); err == nil {
		t.Fatal("expected rejection for oversized domain list")
	}
}

func assertPrivacyScalarBounds(t *testing.T, def PrivacyProxySettings) {
	t.Helper()
	badSize := def
	badSize.MaxImageBytes = 1024
	if err := ValidatePrivacyProxySettings(badSize); err == nil {
		t.Fatal("expected rejection for max_image_bytes below minimum")
	}
	badTimeout := def
	badTimeout.HTTPTimeoutSec = 1
	if err := ValidatePrivacyProxySettings(badTimeout); err == nil {
		t.Fatal("expected rejection for http_timeout_sec below minimum")
	}
	badTTL := def
	badTTL.CacheTTLSec = -1
	if err := ValidatePrivacyProxySettings(badTTL); err == nil {
		t.Fatal("expected rejection for negative cache_ttl_sec")
	}
}

func TestPrivacyProxySettingsRoundTrip(t *testing.T) {
	dir := setupWebhookTestDir(t)
	cleanPrivacyProxyTable(t, dir)
	t.Cleanup(func() { cleanPrivacyProxyTable(t, dir) })

	def, found, err := dir.GetPrivacyProxySettings()
	if err != nil || found {
		t.Fatalf("default = (%+v, %v, %v)", def, found, err)
	}
	want := PrivacyProxySettings{
		Enabled:             true,
		ProxyRemoteImages:   true,
		BlockTrackers:       true,
		Block1x1AtFetch:     true,
		StripTrackingParams: true,
		MaxImageBytes:       2 << 20,
		HTTPTimeoutSec:      15,
		CacheTTLSec:         1800,
		AllowInternalHTTP:   false,
		CustomBlockDomains:  []string{"*.Tracker.Example", "tracker.example"},
		CustomAllowDomains:  []string{"cdn.partner.example"},
	}
	if err := dir.SetPrivacyProxySettings(want); err != nil {
		t.Fatalf("SetPrivacyProxySettings: %v", err)
	}
	got, found, err := dir.GetPrivacyProxySettings()
	if err != nil || !found {
		t.Fatalf("GetPrivacyProxySettings = (%+v, %v, %v)", got, found, err)
	}
	assertPrivacyProxyEqual(t, got, want)
}

func assertPrivacyProxyEqual(t *testing.T, got, want PrivacyProxySettings) {
	t.Helper()
	wantBlock := []string{"tracker.example"}
	if got.MaxImageBytes != want.MaxImageBytes || got.HTTPTimeoutSec != want.HTTPTimeoutSec ||
		got.CacheTTLSec != want.CacheTTLSec || got.UpdatedAt <= 0 ||
		!slices.Equal(got.CustomBlockDomains, wantBlock) ||
		!slices.Equal(got.CustomAllowDomains, want.CustomAllowDomains) {
		t.Fatalf("round-trip mismatch: got=%+v want=%+v", got, want)
	}
}

func cleanPrivacyProxyTable(t *testing.T, dir *SQLDirectory) {
	t.Helper()
	if _, err := dir.db.Exec(`DELETE FROM privacy_proxy_settings`); err != nil {
		t.Fatalf("clean privacy_proxy_settings: %v", err)
	}
}
