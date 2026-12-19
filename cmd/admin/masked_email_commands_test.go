package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestMaskedEmailSettingsCLIFlags(t *testing.T) {
	cur := directory.DefaultMaskedEmailSettings()
	got, err := applyMaskedEmailFlags([]string{
		"--enabled=on",
		"--max-per-user=50",
		"--default-format=alnum",
		"--allow-prefix=off",
		"--allow-domain-aliases=on",
	}, cur)
	if err != nil {
		t.Fatalf("applyMaskedEmailFlags valid: %v", err)
	}
	if !got.Enabled || got.MaxPerUser != 50 || got.DefaultFormat != directory.MaskedEmailFormatAlnum ||
		got.AllowCustomPrefix || !got.AllowDomainAliases {
		t.Fatalf("unexpected parsed settings: %+v", got)
	}
	if _, err := applyMaskedEmailFlags([]string{"--max-per-user=0"}, cur); err == nil {
		t.Fatal("expected rejection for max-per-user=0")
	}
	if _, err := applyMaskedEmailFlags([]string{"--default-format=invalid"}, cur); err == nil {
		t.Fatal("expected rejection for invalid default-format")
	}
	if _, err := applyMaskedEmailFlags([]string{"--unknown=1"}, cur); err == nil {
		t.Fatal("expected rejection for unknown flag")
	}
}
