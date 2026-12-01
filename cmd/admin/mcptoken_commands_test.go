package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestParseCreateMCPTokenArgs(t *testing.T) {
	email, name, scope, days := parseCreateMCPTokenArgs([]string{
		"admin@acme.test", "Claude", "--scope=read_write", "--expires-days=30",
	})
	if email != "admin@acme.test" || name != "Claude" || scope != directory.MCPScopeReadWrite || days != 30 {
		t.Fatalf("unexpected parse result: %q %q %q %d", email, name, scope, days)
	}

	email, name, scope, days = parseCreateMCPTokenArgs([]string{"admin@acme.test", "RO"})
	if email != "admin@acme.test" || name != "RO" || scope != directory.MCPScopeRead || days != 0 {
		t.Fatalf("unexpected defaults: %q %q %q %d", email, name, scope, days)
	}
}
