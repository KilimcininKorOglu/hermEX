package main

import (
	"slices"
	"testing"

	"hermex/internal/directory"
)

func TestDNSBLCLIRegistrationAndFlags(t *testing.T) {
	want := []string{
		"show-dnsbl-settings",
		"set-dnsbl-settings",
		"list-dnsbl-providers",
		"create-dnsbl-provider",
		"update-dnsbl-provider",
		"delete-dnsbl-provider",
		"list-dnsbl-status",
		"run-dnsbl-sweep",
		"list-dnsbl-runs",
		"show-dnsbl-run",
	}
	names := make([]string, 0, len(commands))
	for i := range commands {
		names = append(names, commands[i].name)
	}
	for i := range want {
		if !slices.Contains(names, want[i]) {
			t.Fatalf("missing CLI command %q", want[i])
		}
	}
	assertDNSBLSettingsFlagParsing(t)
	assertDNSBLProviderFlagParsing(t)
}

func assertDNSBLSettingsFlagParsing(t *testing.T) {
	t.Helper()
	cfg := directory.DefaultDNSBLMonitorSettings()
	args := []string{
		"--enabled=false", "--interval=15", "--timeout=7",
		"--verify-rfc5782=false", "--include-server-ips=false",
		"--extra-ips=203.0.113.5,2001:db8::5", "--auto-pause=true",
		"--min-hits=2", "--prevent-last-ip=false", "--auto-resume=true",
		"--notify-delist=false", "--alert-targets=3,9", "--retention-days=14",
	}
	if err := applyDNSBLSettingsFlags(&cfg, args); err != nil {
		t.Fatalf("applyDNSBLSettingsFlags: %v", err)
	}
	assertParsedDNSBLSettings(t, cfg)
	if err := applyDNSBLSettingsFlags(&cfg, []string{"--bogus=1"}); err == nil {
		t.Fatal("expected unknown settings flag to fail")
	}
}

func assertParsedDNSBLSettings(t *testing.T, cfg directory.DNSBLMonitorSettings) {
	t.Helper()
	if cfg.Enabled || cfg.IntervalMinutes != 15 || cfg.DNSTimeoutSec != 7 || cfg.AutoPauseMinHits != 2 || !cfg.AutoResumeOnDelist {
		t.Fatalf("unexpected parsed dnsbl settings: %+v", cfg)
	}
	if len(cfg.ExtraIPs) != 2 || len(cfg.AlertTargetIDs) != 2 || cfg.HistoryRetentionDays != 14 {
		t.Fatalf("unexpected slice/retention fields: %+v", cfg)
	}
}

func assertDNSBLProviderFlagParsing(t *testing.T) {
	t.Helper()
	p := directory.DNSBLProvider{Zone: "bl.example.test", Name: "Example"}
	args := []string{"--url=https://bl.example.test", "--weight=55", "--ipv6=false", "--enabled=false", "--expected-codes=127.0.0.2,127.0.0.4"}
	if err := applyDNSBLProviderFlags(&p, args); err != nil {
		t.Fatalf("applyDNSBLProviderFlags: %v", err)
	}
	if p.Weight != 55 || p.IPv6Supported || p.Enabled || len(p.ExpectedCodes) != 2 {
		t.Fatalf("unexpected parsed provider: %+v", p)
	}
	if err := applyDNSBLProviderFlags(&p, []string{"--bad=1"}); err == nil {
		t.Fatal("expected unknown provider flag to fail")
	}
}
