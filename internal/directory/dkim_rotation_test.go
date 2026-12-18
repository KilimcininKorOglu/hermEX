package directory

import (
	"testing"
	"time"
)

func TestDKIMRotationDefaultsAndPolicyInheritance(t *testing.T) {
	d := setupDKIM(t)

	defs, found, err := d.GetDKIMRotationDefaults()
	mustNoErr(t, "initial defaults", err)
	wantEq(t, "defaults absent initially", found, false)
	wantEq(t, "default interval", defs.IntervalDays, DefaultDKIMRotationIntervalDays)
	wantEq(t, "default grace", defs.GracePeriodDays, DefaultDKIMRotationGraceDays)
	wantEq(t, "default enabled", defs.Enabled, false)

	defs.Enabled = true
	defs.IntervalDays = 60
	defs.GracePeriodDays = 10
	defs.KeyType = "ed25519"
	defs.SelectorPrefix = "mailkey"
	defs.RevokeMode = DKIMRevokeEmptyP
	defs.DNSCheckIntervalMinutes = 15
	mustNoErr(t, "save defaults", d.SetDKIMRotationDefaults(defs))

	eff, err := d.EffectiveDKIMRotationPolicy("example.com")
	mustNoErr(t, "effective defaults", err)
	wantEq(t, "inherited enabled", eff.Enabled, true)
	wantEq(t, "inherited interval", eff.IntervalDays, 60)
	wantEq(t, "inherited key type", eff.KeyType, "ed25519")
	wantEq(t, "inherited prefix", eff.SelectorPrefix, "mailkey")
	wantEq(t, "inherited revoke", eff.RevokeMode, DKIMRevokeEmptyP)
	wantEq(t, "no override yet", eff.HasOverride, false)

	provID, err := d.CreateACMEDNSProvider(ACMEDNSProvider{
		Name: "dkim-cf", Provider: ACMEDNSProviderCloudflare, Enabled: true,
		Credentials: map[string]string{"api_token": "tok"},
	})
	mustNoErr(t, "create provider", err)

	ovrInterval := 30
	ovrAutoPub := false
	mustNoErr(t, "save override", d.SetDKIMRotationPolicy(DKIMRotationPolicy{
		Domain:         "example.com",
		IntervalDays:   &ovrInterval,
		AutoPublishDNS: &ovrAutoPub,
		DNSProviderID:  &provID,
	}))

	effOvr, err := d.EffectiveDKIMRotationPolicy("example.com")
	mustNoErr(t, "effective override", err)
	wantEq(t, "override has_override", effOvr.HasOverride, true)
	wantEq(t, "override interval", effOvr.IntervalDays, 30)
	wantEq(t, "override auto publish", effOvr.AutoPublishDNS, false)
	wantEq(t, "fallback enabled", effOvr.Enabled, true)
	if effOvr.DNSProviderID == nil || *effOvr.DNSProviderID != provID {
		t.Fatalf("DNSProviderID = %v, want %d", effOvr.DNSProviderID, provID)
	}

	deleted, err := d.DeleteDKIMRotationPolicy("example.com")
	mustNoErr(t, "delete override", err)
	wantEq(t, "deleted policy", deleted, true)
}

func TestDKIMRotationPolicyValidationRejectsBadInputs(t *testing.T) {
	d := setupDKIM(t)
	badInterval := 3
	if err := d.SetDKIMRotationDefaults(DKIMRotationDefaults{IntervalDays: 3}); err == nil {
		t.Fatal("expected error for short default interval")
	}
	if err := d.SetDKIMRotationDefaults(DKIMRotationDefaults{SelectorPrefix: "_bad"}); err == nil {
		t.Fatal("expected error for invalid selector prefix")
	}
	if err := d.SetDKIMRotationPolicy(DKIMRotationPolicy{Domain: "example.com", IntervalDays: &badInterval}); err == nil {
		t.Fatal("expected error for short policy interval")
	}
	if err := d.SetDKIMRotationPolicy(DKIMRotationPolicy{Domain: "example.com", RevokeMode: "invalid"}); err == nil {
		t.Fatal("expected error for bad revoke mode")
	}
}

func TestDKIMLifecyclePromoteAndRetire(t *testing.T) {
	d := setupDKIM(t)
	mustNoErr(t, "initial key", d.SetDKIMKey("example.com", "hermex", []byte("PRIV1"), "v=DKIM1; k=rsa; p=PUB1"))
	mustNoErr(t, "enable initial key", d.SetDKIMEnabled("example.com", true))

	mustNoErr(t, "stage next", d.StageDKIMKey("example.com", "hermex-202612", "ed25519", []byte("PRIV2"), "v=DKIM1; k=ed25519; p=PUB2"))
	if err := d.StageDKIMKey("example.com", "hermex-202612", "ed25519", []byte("PRIV3"), "v=DKIM1; k=ed25519; p=PUB3"); err == nil {
		t.Fatal("expected duplicate selector stage error")
	}
	mustNoErr(t, "mark published", d.MarkDKIMKeyDNSPublished("example.com", "hermex-202612"))
	nowMs := time.Unix(1790000000, 0).UnixMilli()
	mustNoErr(t, "mark verified", d.MarkDKIMKeyDNSVerified("example.com", "hermex-202612", nowMs))

	// Old key still signs while new key is only pending_dns.
	_, activeSel, found, err := d.DKIMKey("example.com")
	mustNoErr(t, "dkim key before promote", err)
	wantEq(t, "found before promote", found, true)
	wantEq(t, "active selector before promote", activeSel, "hermex")

	// Promote new key: old key goes retiring with empty private key immediately.
	mustNoErr(t, "promote", d.PromoteDKIMKey("example.com", "hermex-202612", 14, nowMs))
	pem2, sel2, found2, err2 := d.DKIMKey("example.com")
	mustNoErr(t, "dkim key after promote", err2)
	wantEq(t, "found after promote", found2, true)
	wantEq(t, "active selector after promote", sel2, "hermex-202612")
	wantEq(t, "active pem after promote", string(pem2), "PRIV2")

	if err := d.SetActiveDKIMKey("example.com", "hermex"); err == nil {
		t.Fatal("expected refusal activating retiring key whose private key was purged")
	}

	keys, err := d.ListDKIMKeys("example.com")
	mustNoErr(t, "list keys after promote", err)
	wantEq(t, "two keys present", len(keys), 2)
	wantEq(t, "first key status", keys[0].Status, DKIMStatusActive)
	wantEq(t, "second key status", keys[1].Status, DKIMStatusRetiring)
	wantEq(t, "retire_after set", keys[1].RetireAfter > nowMs, true)

	mustNoErr(t, "retire old", d.RetireDKIMKey("example.com", "hermex", nowMs+1000))
	if err := d.StageDKIMKey("example.com", "hermex", "rsa", []byte("REUSE"), "v=DKIM1; k=rsa; p=REUSE"); err == nil {
		t.Fatal("expected refusal reusing retired selector")
	}
	mustNoErr(t, "update state", d.UpdateDKIMRotationState("example.com", nowMs, nowMs+1000, ""))
	eff, err := d.EffectiveDKIMRotationPolicy("example.com")
	mustNoErr(t, "read updated state", err)
	wantEq(t, "last rotated recorded", eff.LastRotatedAt, nowMs)
}
