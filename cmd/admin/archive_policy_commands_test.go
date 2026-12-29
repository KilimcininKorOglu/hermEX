package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestApplyArchivePolicyFlags(t *testing.T) {
	cfg := directory.DefaultArchivePolicySettings()
	err := applyArchivePolicyFlags(&cfg, []string{
		"--enabled=off",
		"--encrypted-action=reject",
		"--bomb-action=quarantine",
		"--max-ratio=50",
		"--max-bytes=2097152",
		"--max-entries=250",
		"--max-depth=2",
		"--exempt-office=on",
	})
	if err != nil {
		t.Fatalf("applyArchivePolicyFlags: %v", err)
	}
	assertArchiveFlagsParsed(t, cfg)
	if err := applyArchivePolicyFlags(&cfg, []string{"--bad=1"}); err == nil {
		t.Fatalf("expected unknown option error")
	}
	if err := applyArchivePolicyFlags(&cfg, []string{"--max-ratio=abc"}); err == nil {
		t.Fatalf("expected invalid max-ratio error")
	}
}

func assertArchiveFlagsParsed(t *testing.T, cfg directory.ArchivePolicySettings) {
	t.Helper()
	want := directory.ArchivePolicySettings{
		Enabled: false, EncryptedAction: "reject", BombAction: "quarantine",
		MaxRatio: 50, MaxUncompressedBytes: 2097152, MaxEntries: 250, MaxDepth: 2, ExemptOfficeEncrypted: true,
	}
	if cfg != want {
		t.Fatalf("got %+v, want %+v", cfg, want)
	}
}
