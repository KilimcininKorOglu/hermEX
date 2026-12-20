package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestSpamTrapCLIFlagsAndRegistration(t *testing.T) {
	expected := []string{
		"show-spam-trap-settings", "set-spam-trap-settings",
		"list-spam-traps", "create-spam-trap", "update-spam-trap", "delete-spam-trap",
		"list-spam-trap-hits", "spam-trap-stats",
		"list-spam-trap-blocked-ips", "block-spam-trap-ip", "unblock-spam-trap-ip",
		"prune-spam-traps", "test-spam-trap",
	}
	for i := range expected {
		if cmd, ok := lookup(expected[i]); !ok || cmd.name == "" {
			t.Fatalf("missing CLI command %q", expected[i])
		}
	}
	cfg := directory.DefaultSpamTrapSettings()
	err := applySpamTrapSettingsFlags(&cfg, []string{
		"--enabled=false", "--default-action=reject", "--bayes-weight=4",
		"--block-ip-threshold=3", "--exempt-ips=10.0.0.0/8,192.0.2.1",
		"--exempt-domains=a.test,b.test", "--alert-targets=1,2",
	})
	if err != nil {
		t.Fatalf("applySpamTrapSettingsFlags: %v", err)
	}
	assertSpamTrapParsedFlags(t, cfg)
	if err := applySpamTrapSettingsFlags(&cfg, []string{"--unknown=1"}); err == nil {
		t.Fatal("expected error for unknown flag")
	}
	if err := applySpamTrapSettingsFlags(&cfg, []string{"badflag"}); err == nil {
		t.Fatal("expected error for malformed flag")
	}
}

func assertSpamTrapParsedFlags(t *testing.T, cfg directory.SpamTrapSettings) {
	t.Helper()
	if cfg.Enabled || cfg.DefaultSMTPAction != "reject" || cfg.BayesWeight != 4 || cfg.BlockIPThreshold != 3 {
		t.Fatalf("unexpected parsed scalar config: %+v", cfg)
	}
	if len(cfg.ExemptIPs) != 2 || len(cfg.AlertTargetIDs) != 2 {
		t.Fatalf("unexpected parsed list config: %+v", cfg)
	}
}
