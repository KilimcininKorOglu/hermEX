package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestFederationCommandsRegistered(t *testing.T) {
	want := map[string]bool{
		"show-federation-settings":       false,
		"set-federation-settings":        false,
		"rotate-federation-key":          false,
		"list-federation-relationships":  false,
		"create-federation-relationship": false,
		"update-federation-relationship": false,
		"delete-federation-relationship": false,
		"rotate-federation-secret":       false,
		"test-federation-relationship":   false,
		"list-federation-logs":           false,
	}
	for _, cmd := range commands {
		if _, ok := want[cmd.name]; ok {
			want[cmd.name] = true
		}
	}
	for name, seen := range want {
		if !seen {
			t.Errorf("CLI command %q not registered", name)
		}
	}
}

func TestFederationCommandFlags(t *testing.T) {
	st := directory.DefaultFederationSettings()
	if err := applyFedSettingFlag(&st, "--enabled=true"); err != nil || !st.Enabled {
		t.Fatalf("--enabled failed: %v", err)
	}
	if err := applyFedSettingFlag(&st, "--token-ttl=180"); err != nil || st.TokenTTLSeconds != 180 {
		t.Fatalf("--token-ttl failed: %v", err)
	}
	if err := applyFedSettingFlag(&st, "--unknown=1"); err == nil {
		t.Fatal("expected error for unknown flag")
	}
	assertFedRelFlagParsing(t)
}

func assertFedRelFlagParsing(t *testing.T) {
	t.Helper()
	var in directory.FederationRelationshipInput
	if err := applyFedRelFlags(&in, []string{"--target-type=hermex", "--auth-mode=ed25519", "--outbound-detail=limited_details", "--shared-secret=abc"}); err != nil {
		t.Fatalf("applyFedRelFlags failed: %v", err)
	}
	if in.TargetType != "hermex" || in.AuthMode != "ed25519" || in.SharedSecret == nil || *in.SharedSecret != "abc" {
		t.Fatalf("unexpected parsed input: %#v", in)
	}
}
