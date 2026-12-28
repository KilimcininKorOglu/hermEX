package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestDKIMRotationDefaultsCLIFlags(t *testing.T) {
	var defs directory.DKIMRotationDefaults
	err := parseDKIMRotationDefaultsFlags([]string{
		"--enabled=true",
		"--interval-days=60",
		"--grace-days=10",
		"--key-type=ed25519",
		"--selector-prefix=rotkey",
		"--auto-publish-dns=false",
		"--revoke-mode=empty_p",
		"--check-interval-min=15",
	}, &defs)
	if err != nil {
		t.Fatalf("parseDKIMRotationDefaultsFlags failed: %v", err)
	}
	wantTrue(t, "enabled", defs.Enabled)
	wantFalse(t, "auto_publish_dns", defs.AutoPublishDNS)
	wantIntEq(t, "interval_days", defs.IntervalDays, 60)
	wantIntEq(t, "grace_period_days", defs.GracePeriodDays, 10)
	wantIntEq(t, "check_interval_min", defs.DNSCheckIntervalMinutes, 15)
	wantStrEq(t, "key_type", defs.KeyType, "ed25519")
	wantStrEq(t, "selector_prefix", defs.SelectorPrefix, "rotkey")
	wantStrEq(t, "revoke_mode", defs.RevokeMode, directory.DKIMRevokeEmptyP)
}

func TestDKIMRotationDualKeyTypeFlag(t *testing.T) {
	var defs directory.DKIMRotationDefaults
	if err := parseDKIMRotationDefaultsFlags([]string{"--key-type=dual"}, &defs); err != nil {
		t.Fatalf("parse dual flag failed: %v", err)
	}
	wantStrEq(t, "dual key_type", defs.KeyType, directory.DKIMKeyTypeDual)
}

func TestDKIMRotationDomainCLIFlags(t *testing.T) {
	var pol directory.DKIMRotationPolicy
	reset, err := parseDKIMRotationDomainFlags([]string{
		"--enabled=true",
		"--interval-days=30",
		"--grace-days=7",
		"--dns-provider-id=4",
		"--revoke-mode=delete",
	}, &pol)
	assertNoErrReset(t, reset, err)
	assertPtrBoolTrue(t, "enabled", pol.Enabled)
	assertPtrIntEq(t, "interval_days", pol.IntervalDays, 30)
	assertPtrInt64Eq(t, "dns_provider_id", pol.DNSProviderID, 4)

	reset2, err := parseDKIMRotationDomainFlags([]string{"--clear-dns-provider", "--reset"}, &pol)
	if err != nil {
		t.Fatalf("reset parse error: %v", err)
	}
	wantTrue(t, "reset2", reset2)
	if pol.DNSProviderID != nil {
		t.Fatalf("expected nil DNSProviderID, got %v", pol.DNSProviderID)
	}
}

func assertNoErrReset(t *testing.T, reset bool, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("parseDKIMRotationDomainFlags error: %v", err)
	}
	wantFalse(t, "reset", reset)
}

func assertPtrBoolTrue(t *testing.T, name string, p *bool) {
	t.Helper()
	if p == nil {
		t.Fatalf("%s is nil", name)
	}
	wantTrue(t, name, *p)
}

func assertPtrIntEq(t *testing.T, name string, p *int, want int) {
	t.Helper()
	if p == nil {
		t.Fatalf("%s is nil", name)
	}
	wantIntEq(t, name, *p, want)
}

func assertPtrInt64Eq(t *testing.T, name string, p *int64, want int64) {
	t.Helper()
	if p == nil || *p != want {
		t.Fatalf("%s = %v, want %d", name, p, want)
	}
}

func wantTrue(t *testing.T, name string, got bool) {
	t.Helper()
	if !got {
		t.Errorf("%s = false, want true", name)
	}
}

func wantFalse(t *testing.T, name string, got bool) {
	t.Helper()
	if got {
		t.Errorf("%s = true, want false", name)
	}
}

func wantIntEq(t *testing.T, name string, got, want int) {
	t.Helper()
	if got != want {
		t.Errorf("%s = %d, want %d", name, got, want)
	}
}

func wantStrEq(t *testing.T, name, got, want string) {
	t.Helper()
	if got != want {
		t.Errorf("%s = %q, want %q", name, got, want)
	}
}
