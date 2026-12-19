package main

import (
	"slices"
	"testing"

	"hermex/internal/directory"
)

func TestPrivacyProxySettingsCLIFlags(t *testing.T) {
	cur := directory.DefaultPrivacyProxySettings()
	got, err := applyPrivacyProxyFlags([]string{
		"--enabled=on",
		"--proxy-remote=on",
		"--block-trackers=on",
		"--block-1x1=off",
		"--strip-params=on",
		"--allow-internal-http=off",
		"--max-bytes=2097152",
		"--http-timeout=15",
		"--cache-ttl=600",
		"--block-domains=t1.example,t2.example",
		"--allow-domains=cdn.example",
	}, cur)
	if err != nil {
		t.Fatalf("applyPrivacyProxyFlags: %v", err)
	}
	assertCLIFlagsParsed(t, got)
	if _, err := applyPrivacyProxyFlags([]string{"--http-timeout=1"}, cur); err == nil {
		t.Fatal("expected out-of-range timeout rejection")
	}
	if _, err := applyPrivacyProxyFlags([]string{"--bogus=on"}, cur); err == nil {
		t.Fatal("expected unknown flag rejection")
	}
}

func assertCLIFlagsParsed(t *testing.T, got directory.PrivacyProxySettings) {
	t.Helper()
	if got.Block1x1AtFetch || got.MaxImageBytes != 2097152 || got.HTTPTimeoutSec != 15 || got.CacheTTLSec != 600 {
		t.Fatalf("unexpected parsed scalar flags: %+v", got)
	}
	if !slices.Equal(got.CustomBlockDomains, []string{"t1.example", "t2.example"}) ||
		!slices.Equal(got.CustomAllowDomains, []string{"cdn.example"}) {
		t.Fatalf("unexpected parsed domain lists: %+v", got)
	}
}
