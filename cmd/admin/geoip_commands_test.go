package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestApplyGeoIPUpdateFlags(t *testing.T) {
	cfg := directory.DefaultGeoIPUpdateSettings()
	err := applyGeoIPUpdateFlags(&cfg, []string{
		"--enabled=true",
		"--source=custom_url",
		"--edition=GeoLite2-Country",
		"--account-id=42",
		"--license-key=secret-key",
		"--custom-url=https://mirror.example.com/geo.tar.gz",
		"--checksum-url=https://mirror.example.com/geo.tar.gz.sha256",
		"--allow-internal=true",
		"--interval-hours=12",
	})
	if err != nil {
		t.Fatalf("applyGeoIPUpdateFlags: %v", err)
	}
	assertParsedGeoIPFlags(t, cfg)
	if err := applyGeoIPUpdateFlags(&cfg, []string{"--clear-license-key"}); err != nil || cfg.LicenseKey != "" {
		t.Fatalf("clear-license-key got key=%q err=%v", cfg.LicenseKey, err)
	}
	if err := applyGeoIPUpdateFlags(&cfg, []string{"--interval-hours=nope"}); err == nil {
		t.Fatal("expected error for malformed interval-hours")
	}
	if err := applyGeoIPUpdateFlags(&cfg, []string{"--unknown=1"}); err == nil {
		t.Fatal("expected error for unknown flag")
	}
}

func assertParsedGeoIPFlags(t *testing.T, cfg directory.GeoIPUpdateSettings) {
	t.Helper()
	want := directory.GeoIPUpdateSettings{
		Enabled:          true,
		SourceMode:       "custom_url",
		EditionID:        "GeoLite2-Country",
		AccountID:        "42",
		LicenseKey:       "secret-key",
		CustomURL:        "https://mirror.example.com/geo.tar.gz",
		ChecksumURL:      "https://mirror.example.com/geo.tar.gz.sha256",
		AllowInternalURL: true,
		IntervalHours:    12,
	}
	if cfg != want {
		t.Fatalf("got %+v, want %+v", cfg, want)
	}
}
