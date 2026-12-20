package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestDNSSyncCommandsRegisteredAndFlagsParsed(t *testing.T) {
	want := []string{
		"show-dns-sync-settings",
		"set-dns-sync-settings",
		"list-dns-sync-policies",
		"show-domain-dns-sync",
		"set-domain-dns-sync",
		"plan-domain-dns-sync",
		"apply-domain-dns-sync",
		"run-dns-sync-sweep",
		"list-dns-sync-runs",
		"show-dns-sync-run",
	}
	for _, name := range want {
		if _, ok := lookup(name); !ok {
			t.Fatalf("expected CLI command %q to be registered", name)
		}
	}
	assertParsedDNSSyncSettingsFlags(t)
	assertParsedDomainDNSSyncFlags(t)
}

func assertParsedDNSSyncSettingsFlags(t *testing.T) {
	t.Helper()
	st, err := parseDNSSyncSettingsFlags([]string{"--enabled=true", "--interval-min=15", "--default-ttl=600", "--retention-days=14"}, directory.DefaultDNSSyncSettings())
	if err != nil || !st.Enabled || st.CheckIntervalMinutes != 15 || st.DefaultTTLSeconds != 600 || st.RunRetentionDays != 14 {
		t.Fatalf("unexpected parsed settings: %+v err=%v", st, err)
	}
}

func assertParsedDomainDNSSyncFlags(t *testing.T) {
	t.Helper()
	pol, err := parseDomainDNSSyncFlags([]string{"--mode=auto_repair", "--provider-id=7", "--zone=example.com", "--groups=mx,spf,dkim", "--ttl=300", "--interval-min=30"}, directory.DefaultDomainDNSSyncPolicy(1, "example.com"))
	if err != nil || pol.Mode != directory.DNSSyncModeAutoRepair || pol.ProviderID == nil || *pol.ProviderID != 7 {
		t.Fatalf("unexpected parsed policy header: %+v err=%v", pol, err)
	}
	if pol.ZoneName != "example.com" || len(pol.RecordGroups) != 3 || pol.TTLSeconds != 300 || pol.CheckIntervalMinutes != 30 {
		t.Fatalf("unexpected parsed policy fields: %+v", pol)
	}
}
