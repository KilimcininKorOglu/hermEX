package main

import (
	"slices"
	"testing"

	"hermex/internal/directory"
)

func TestQuotaWarningCLICommandsAndFlags(t *testing.T) {
	assertQuotaWarningCommandsRegistered(t)
	assertQuotaWarningCLIFlagParsing(t)
}

func assertQuotaWarningCommandsRegistered(t *testing.T) {
	t.Helper()
	names := map[string]bool{}
	for i := range commands {
		names[commands[i].name] = true
	}
	want := []string{
		"list-quota-warning-policies",
		"set-quota-warning-policy",
		"delete-quota-warning-policy",
		"list-quota-warning-states",
		"run-quota-warning-sweep",
		"reset-quota-warning-state",
	}
	for _, w := range want {
		if !names[w] {
			t.Errorf("missing CLI subcommand %q", w)
		}
	}
}

func assertQuotaWarningCLIFlagParsing(t *testing.T) {
	t.Helper()
	set := directory.DefaultSystemEmailSettings()
	err := applySystemEmailSettingsFlags([]string{
		"--thresholds=75,85,95",
		"--notify-admin=true",
		"--admin-threshold=95",
		"--admin-email=ops@acme.test",
	}, &set)
	if err != nil {
		t.Fatalf("applySystemEmailSettingsFlags: %v", err)
	}
	if !slices.Equal(set.QuotaWarnThresholds, []int{75, 85, 95}) || !set.QuotaWarnNotifyAdmin || set.QuotaWarnAdminEmail != "ops@acme.test" {
		t.Fatalf("unexpected settings: %+v", set)
	}
	pol := directory.QuotaWarningPolicy{ScopeType: "domain", ScopeID: 1, Enabled: true, Thresholds: []int{80, 90, 95}, CooldownHours: 24, AdminThresholdPct: 95}
	if err := parseQuotaPolicyCLIFlags([]string{"--thresholds=bad"}, &pol); err == nil {
		t.Fatal("expected invalid thresholds error")
	}
	if err := parseQuotaPolicyCLIFlags([]string{"--thresholds=70,85,95", "--cooldown-hours=12", "--notify-admin=true"}, &pol); err != nil {
		t.Fatalf("parseQuotaPolicyCLIFlags: %v", err)
	}
	if pol.CooldownHours != 12 || !pol.NotifyAdmin || !slices.Equal(pol.Thresholds, []int{70, 85, 95}) {
		t.Fatalf("unexpected policy: %+v", pol)
	}
}
