package main

import (
	"slices"
	"testing"
)

func registeredCommandNames() []string {
	names := make([]string, 0, len(commands))
	for i := range commands {
		names = append(names, commands[i].name)
	}
	return names
}

func assertMPFlags(t *testing.T) {
	t.Helper()
	domID, user, prov, st, lim, err := parseMPFilterFlags([]string{
		"list-mobile-push-devices", "--domain-id=3", "--user=alice@test", "--provider=apns", "--status=active", "--limit=25",
	})
	if err != nil || domID != 3 || user != "alice@test" || prov != "apns" || st != "active" || lim != 25 {
		t.Fatalf("unexpected parsed flags: dom=%d user=%q prov=%q st=%q lim=%d err=%v", domID, user, prov, st, lim, err)
	}
	if _, _, _, _, _, uerr := parseMPFilterFlags([]string{"list-mobile-push-devices", "--bogus=1"}); uerr == nil {
		t.Fatal("expected error for unknown flag")
	}
}

func TestMobilePushCLICommandsRegisteredAndFlagsParsed(t *testing.T) {
	expected := []string{
		"show-mobile-push-config",
		"set-mobile-push-config",
		"delete-mobile-push-config",
		"list-mobile-push-devices",
		"delete-mobile-push-device",
		"test-mobile-push-device",
		"list-mobile-push-deliveries",
		"dispatch-mobile-push",
		"prune-dead-mobile-push-devices",
		"mobile-push-summary",
	}
	names := registeredCommandNames()
	for i := range expected {
		if !slices.Contains(names, expected[i]) {
			t.Fatalf("missing CLI command %q", expected[i])
		}
	}
	assertMPFlags(t)
}
