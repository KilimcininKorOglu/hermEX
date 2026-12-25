package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestOnboardingCommandsRegistered(t *testing.T) {
	expected := []string{
		"onboarding-settings", "set-onboarding-settings",
		"list-domain-onboarding", "show-domain-onboarding",
		"create-domain-onboarding", "verify-domain-onboarding",
		"retry-domain-onboarding", "cancel-domain-onboarding",
		"run-domain-onboarding-sweep",
	}
	for i := range expected {
		name := expected[i]
		cmd, ok := lookup(name)
		if !ok || cmd.name != name {
			t.Errorf("lookup(%q) failed", name)
		}
	}
}

func TestParseOnboardingSettingsFlags(t *testing.T) {
	cur := directory.DefaultDomainOnboardingSettings()
	got, err := parseOnboardingSettingsFlags([]string{
		"--enabled=false", "--public-signup=true", "--interval-min=15",
		"--token-ttl-hours=72", "--auto-dkim=false", "--auto-dns-sync=true",
		"--auto-acme=false", "--dns-sync-mode=detect_only",
	}, cur)
	if err != nil {
		t.Fatalf("parseOnboardingSettingsFlags failed: %v", err)
	}
	want := directory.DomainOnboardingSettings{
		Enabled:              false,
		PublicSignupEnabled:  true,
		CheckIntervalMinutes: 15,
		TokenTTLHours:        72,
		AutoDKIM:             false,
		AutoDNSSync:          true,
		AutoACME:             false,
		DefaultDNSSyncMode:   directory.DNSSyncModeDetectOnly,
	}
	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	if _, err := parseOnboardingSettingsFlags([]string{"--bogus=1"}, cur); err == nil {
		t.Error("expected unknown flag error")
	}
}

func TestParseCreateOnboardingFlags(t *testing.T) {
	in, err := parseCreateOnboardingFlags("acme.test", []string{
		"--create-org", "--org-name=Acme", "--admin-local=owner", "--admin-password=SecretPass!1", "--dns-provider-id=7",
	})
	if err != nil {
		t.Fatalf("parseCreateOnboardingFlags failed: %v", err)
	}
	if in.DomainName != "acme.test" || !in.CreateOrg || in.OrgName != "Acme" || in.AdminLocalPart != "owner" ||
		in.DNSProviderID == nil || *in.DNSProviderID != 7 {
		t.Fatalf("unexpected input: %+v", in)
	}
}
