package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestStructuredCardSettingsCLIFlags(t *testing.T) {
	cur := directory.DefaultStructuredCardSettings()
	got, err := applyStructuredCardFlags([]string{
		"--enabled=on",
		"--allow-jsonld=on",
		"--allow-microdata=off",
		"--require-auth-pass=on",
		"--allow-external-actions=off",
		"--max-cards=6",
		"--max-html-kb=256",
	}, cur)
	if err != nil {
		t.Fatalf("applyStructuredCardFlags: %v", err)
	}
	if got.AllowMicrodata || !got.RequireAuthPass || got.AllowExternalActions || got.MaxCardsPerMessage != 6 || got.MaxHTMLBytes != 256<<10 {
		t.Fatalf("unexpected parsed flags: %+v", got)
	}
	if _, err := applyStructuredCardFlags([]string{"--max-cards=0"}, cur); err == nil {
		t.Fatal("expected max-cards=0 rejected")
	}
	if _, err := applyStructuredCardFlags([]string{"--max-html-kb=8"}, cur); err == nil {
		t.Fatal("expected max-html-kb=8 rejected")
	}
	if _, err := applyStructuredCardFlags([]string{"--bogus=on"}, cur); err == nil {
		t.Fatal("expected unknown flag rejected")
	}
}
