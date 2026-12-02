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
	for _, flag := range []string{"--enable", "--max-total=2000", "--max-per-client=100"} {
		if err := parseConnLimitFlag(flag, &s); err != nil {
			t.Fatalf("parseConnLimitFlag(%q) failed: %v", flag, err)
		}
	}
	if !s.Enabled || s.MaxTotal != 2000 || s.MaxPerClient != 100 {
		t.Errorf("parseConnLimitFlag failed: %+v", s)
	}
	if err := parseConnLimitFlag("--disable", &s); err != nil || s.Enabled {
		t.Errorf("parseConnLimitFlag disable failed: %v, %+v", err, s)
	}
	for _, bad := range []string{"--unknown=1", "--max-total=0", "--max-per-client=abc"} {
		if err := parseConnLimitFlag(bad, &s); err == nil {
			t.Errorf("parseConnLimitFlag(%q) should fail", bad)
		}
	}
}

func TestParseHTTPRateLimitFlag(t *testing.T) {
	var s directory.HTTPRateLimitSettings
	for _, flag := range []string{"--enable", "--burst=250", "--window=120"} {
		if err := parseHTTPRateLimitFlag(flag, &s); err != nil {
			t.Fatalf("parseHTTPRateLimitFlag(%q) failed: %v", flag, err)
		}
	}
	if !s.Enabled || s.Burst != 250 || s.WindowSeconds != 120 {
		t.Errorf("parseHTTPRateLimitFlag failed: %+v", s)
	}
	if err := parseHTTPRateLimitFlag("--disable", &s); err != nil || s.Enabled {
		t.Errorf("parseHTTPRateLimitFlag disable failed: %v, %+v", err, s)
	}
	for _, bad := range []string{"--bogus", "--burst=-1", "--window=0"} {
		if err := parseHTTPRateLimitFlag(bad, &s); err == nil {
			t.Errorf("parseHTTPRateLimitFlag(%q) should fail", bad)
		}
	}
}

func TestParseLoginLockoutFlag(t *testing.T) {
	var s directory.LoginLockoutSettings
	for _, flag := range []string{"--max-fails=10", "--window=600", "--lockout=1800"} {
		if err := parseLoginLockoutFlag(flag, &s); err != nil {
			t.Fatalf("parseLoginLockoutFlag(%q) failed: %v", flag, err)
		}
	}
	if s.MaxFails != 10 || s.WindowSeconds != 600 || s.LockoutSeconds != 1800 {
		t.Errorf("parseLoginLockoutFlag failed: %+v", s)
	}
	for _, bad := range []string{"--unknown=1", "--max-fails=0", "--lockout=xyz"} {
		if err := parseLoginLockoutFlag(bad, &s); err == nil {
			t.Errorf("parseLoginLockoutFlag(%q) should fail", bad)
		}
	}
}
