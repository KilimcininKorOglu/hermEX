package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestApplyRSSFlags(t *testing.T) {
	def := directory.DefaultRSSSettings()
	got, err := applyRSSFlags([]string{
		"--enabled=off",
		"--allow-internal-http=on",
		"--http-timeout=15",
		"--min-refresh=120",
		"--default-refresh=600",
		"--max-bytes=1048576",
		"--max-feeds=10",
		"--max-items=30",
	}, def)
	if err != nil {
		t.Fatalf("applyRSSFlags valid: %v", err)
	}
	if got.Enabled || !got.AllowInternalHTTP || got.HTTPTimeoutSec != 15 || got.MaxFeedsPerUser != 10 || got.MaxItemsPerFeed != 30 {
		t.Fatalf("unexpected parsed settings: %+v", got)
	}
	if _, err := applyRSSFlags([]string{"--http-timeout=1"}, def); err == nil {
		t.Fatal("expected bounds error for --http-timeout=1")
	}
	if _, err := applyRSSFlags([]string{"--unknown=1"}, def); err == nil {
		t.Fatal("expected error for unknown flag")
	}
}
