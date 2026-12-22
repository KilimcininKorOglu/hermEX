package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestConditionalAccessCLIFlags(t *testing.T) {
	var p directory.ConditionalAccessPolicy
	flags := []string{
		"--name=Office Only",
		"--scope=domain",
		"--scope-id=2",
		"--priority=5",
		"--allow-cidrs=198.51.100.0/24",
		"--block-countries=XX",
		"--require-2fa=true",
		"--block-basic-protocols=imap,pop3",
	}
	for _, f := range flags {
		if err := applyCAFlag(f, &p); err != nil {
			t.Fatalf("applyCAFlag(%q): %v", f, err)
		}
	}
	assertCAParsedPolicy(t, p)
	if err := applyCAFlag("--unknown=1", &p); err == nil {
		t.Fatal("expected unknown option error")
	}
	var in directory.ConditionalAccessInput
	if err := applyCAEvalFlag("--user=alice@example.com", &in); err != nil {
		t.Fatalf("applyCAEvalFlag: %v", err)
	}
	if in.User != "alice@example.com" {
		t.Fatalf("unexpected eval user: %+v", in)
	}
}

func assertCAParsedPolicy(t *testing.T, p directory.ConditionalAccessPolicy) {
	t.Helper()
	if p.Name != "Office Only" || p.ScopeType != "domain" || p.ScopeID != 2 || p.Priority != 5 {
		t.Fatalf("unexpected policy identity: %+v", p)
	}
	if !p.Require2FA || len(p.AllowedCIDRs) != 1 || len(p.BlockedCountries) != 1 || len(p.BlockBasicProtocols) != 2 {
		t.Fatalf("unexpected policy lists/flags: %+v", p)
	}
}
