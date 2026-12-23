package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestVERPCLIFlags(t *testing.T) {
	// Source: CLI parity spec for set-verp-settings and list-verp-* flags with hostile rejections.
	cfg := directory.DefaultVERPBounceSettings()
	for _, arg := range []string{
		"--enabled=false", "--threshold=5", "--window-days=60",
		"--token-ttl-days=7", "--default-action=report_only",
		"--notify-list-owner=false", "--suppress-mail-merge=false", "--event-retention-days=120",
	} {
		if err := applyVERPSettingFlag(arg, &cfg); err != nil {
			t.Fatalf("applyVERPSettingFlag(%q): %v", arg, err)
		}
	}
	assertVERPSettingValues(t, cfg)
	if err := applyVERPSettingFlag("--bogus=1", &cfg); err == nil {
		t.Fatal("expected unknown flag rejected")
	}
	if err := applyVERPSettingFlag("--threshold=abc", &cfg); err == nil {
		t.Fatal("expected non-integer threshold rejected")
	}
	f, err := parseVERPListFlags([]string{"--source-type=mlist", "--source-addr=news@verp.test", "--muted-only=true", "--limit=25"})
	if err != nil || f.sourceType != "mlist" || !f.mutedOnly || f.limit != 25 {
		t.Fatalf("parseVERPListFlags = (%+v, %v)", f, err)
	}
	if _, err := parseVERPListFlags([]string{"--limit=0"}); err == nil {
		t.Fatal("expected non-positive limit rejected")
	}
}

func assertVERPSettingValues(t *testing.T, cfg directory.VERPBounceSettings) {
	t.Helper()
	if cfg.Enabled || cfg.NotifyListOwner || cfg.SuppressMailMerge {
		t.Fatalf("unexpected bool flags: %+v", cfg)
	}
	if cfg.HardBounceThreshold != 5 || cfg.WindowDays != 60 || cfg.TokenTTLDays != 7 || cfg.EventRetentionDays != 120 {
		t.Fatalf("unexpected numeric flags: %+v", cfg)
	}
	if cfg.DefaultAction != "report_only" {
		t.Fatalf("unexpected default action: %q", cfg.DefaultAction)
	}
}
