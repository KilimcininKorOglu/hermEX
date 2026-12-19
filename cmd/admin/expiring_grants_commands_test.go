package main

import (
	"testing"
	"time"
)

func TestExpiringGrantParseExpirySpec(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	cases := []struct {
		raw  string
		want int64
	}{
		{"1700003600", 1700003600},
		{"24h", now.Add(24 * time.Hour).Unix()},
		{"7d", now.Add(7 * 24 * time.Hour).Unix()},
		{"2026-12-31T12:00:00Z", time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC).Unix()},
	}
	for _, tc := range cases {
		ts, err := parseExpirySpec(tc.raw, now)
		if err != nil || ts != tc.want {
			t.Fatalf("parseExpirySpec(%q) = (%d, %v), want (%d, nil)", tc.raw, ts, err, tc.want)
		}
	}
	for _, bad := range []string{"", "0", "-5", "0d", "invalid", "-2h"} {
		if _, bErr := parseExpirySpec(bad, now); bErr == nil {
			t.Fatalf("expected invalid expiry %q to fail", bad)
		}
	}
}

func TestExpiringGrantParseForwardArgs(t *testing.T) {
	dest, ft, opts, err := parseForwardArgs([]string{"bob@example.com", "--keep-copy", "--expires-at=24h", "--note=vacation"})
	if err != nil {
		t.Fatalf("parseForwardArgs: %v", err)
	}
	if dest != "bob@example.com" || ft != 0 || opts.ExpiresAt <= 0 || opts.Note != "vacation" {
		t.Fatalf("unexpected parsed forward args: dest=%q ft=%d opts=%+v", dest, ft, opts)
	}
	if _, _, _, bErr := parseForwardArgs([]string{"bob@example.com", "--unknown"}); bErr == nil {
		t.Fatalf("expected unknown flag error")
	}
}
