package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestUnsubscribeSettingsCLIFlags(t *testing.T) {
	cur := directory.DefaultUnsubscribeSettings()
	got, err := applyUnsubscribeFlags([]string{
		"--enabled=on",
		"--allow-one-click-http=on",
		"--allow-mailto=off",
		"--require-dkim=off",
		"--allow-internal-http=on",
		"--http-timeout=15",
		"--max-scan=4000",
	}, cur)
	if err != nil {
		t.Fatalf("applyUnsubscribeFlags: %v", err)
	}
	if !got.Enabled || got.AllowMailto || got.RequireDKIM || !got.AllowInternalHTTP || got.HTTPTimeoutSec != 15 || got.MaxScanMessages != 4000 {
		t.Fatalf("unexpected parsed settings: %+v", got)
	}
	if _, err := applyUnsubscribeFlags([]string{"--http-timeout=1"}, cur); err == nil {
		t.Fatal("expected out-of-range timeout rejection")
	}
	if _, err := applyUnsubscribeFlags([]string{"--bogus=on"}, cur); err == nil {
		t.Fatal("expected unknown flag rejection")
	}
}
