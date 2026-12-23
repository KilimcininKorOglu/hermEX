package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestIPDefenseCLIFlags(t *testing.T) {
	// Source: CLI parity spec for set-ip-defense-settings, ban-ip, and list-ip-defense-events flags.
	assertIPDefenseSettingFlags(t)
	assertIPDefenseBanAndEventFlags(t)
}

func assertIPDefenseSettingFlags(t *testing.T) {
	t.Helper()
	cfg := directory.DefaultIPDefenseSettings()
	for _, arg := range []string{"--enabled=false", "--auth-fail-threshold=20", "--tarpit-base-ms=250", "--exempt-private=true"} {
		if err := applyIPDefenseCLIFlag(arg, &cfg); err != nil {
			t.Fatalf("applyIPDefenseCLIFlag(%q): %v", arg, err)
		}
	}
	if cfg.Enabled || cfg.AuthFailThreshold != 20 || cfg.TarpitBaseMS != 250 || !cfg.ExemptPrivate {
		t.Fatalf("unexpected cfg: %+v", cfg)
	}
	if err := applyIPDefenseCLIFlag("--bogus=1", &cfg); err == nil {
		t.Fatal("expected unknown flag rejected")
	}
}

func assertIPDefenseBanAndEventFlags(t *testing.T) {
	t.Helper()
	ttl, perm, reason, err := applyBanIPFlag("--ttl-seconds=600", 60, false, "")
	if err != nil || ttl != 600 || perm || reason != "" {
		t.Fatalf("ttl parse failed: %v %d %v %q", err, ttl, perm, reason)
	}
	if _, _, _, err := applyBanIPFlag("--ttl-seconds=5", 60, false, ""); err == nil {
		t.Fatal("expected ttl below 30 rejected")
	}
	var f directory.IPDefenseEventFilter
	if err := applyIPDefenseEventFlag("--protocol=smtp", &f); err != nil || f.Protocol != "smtp" {
		t.Fatalf("event protocol parse failed: %v %+v", err, f)
	}
}
