package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestPolicyCommandsRegistered(t *testing.T) {
	expected := []string{
		"set-conn-limits", "set-http-limits", "set-login-lockout",
		"set-password-policy", "set-log-retention", "set-dumpster-retention",
	}
	for idx := range expected {
		name := expected[idx]
		cmd, ok := lookup(name)
		if !ok || cmd.name != name {
			t.Errorf("lookup(%q) failed", name)
		}
	}
}

func TestParseConnLimitFlag(t *testing.T) {
	var s directory.ConnLimitSettings
	parseConnLimitFlag("--enable", &s)
	parseConnLimitFlag("--max-total=2000", &s)
	parseConnLimitFlag("--max-per-client=100", &s)
	if !s.Enabled || s.MaxTotal != 2000 || s.MaxPerClient != 100 {
		t.Errorf("parseConnLimitFlag failed: %+v", s)
	}
	parseConnLimitFlag("--disable", &s)
	if s.Enabled {
		t.Errorf("parseConnLimitFlag disable failed: %+v", s)
	}
}

func TestParseHTTPRateLimitFlag(t *testing.T) {
	var s directory.HTTPRateLimitSettings
	parseHTTPRateLimitFlag("--enable", &s)
	parseHTTPRateLimitFlag("--burst=250", &s)
	parseHTTPRateLimitFlag("--window=120", &s)
	if !s.Enabled || s.Burst != 250 || s.WindowSeconds != 120 {
		t.Errorf("parseHTTPRateLimitFlag failed: %+v", s)
	}
	parseHTTPRateLimitFlag("--disable", &s)
	if s.Enabled {
		t.Errorf("parseHTTPRateLimitFlag disable failed: %+v", s)
	}
}

func TestParseLoginLockoutFlag(t *testing.T) {
	var s directory.LoginLockoutSettings
	parseLoginLockoutFlag("--max-fails=10", &s)
	parseLoginLockoutFlag("--window=600", &s)
	parseLoginLockoutFlag("--lockout=1800", &s)
	if s.MaxFails != 10 || s.WindowSeconds != 600 || s.LockoutSeconds != 1800 {
		t.Errorf("parseLoginLockoutFlag failed: %+v", s)
	}
}
