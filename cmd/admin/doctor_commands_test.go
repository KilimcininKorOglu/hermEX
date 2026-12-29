package main

import (
	"testing"
	"time"
)

func TestParseDoctorFlags(t *testing.T) {
	got, err := parseDoctorFlags([]string{
		"--format=json",
		"--domain=example.com",
		"--skip-dns",
		"--skip-ntp",
		"--ntp-server=127.0.0.1:123",
		"--timeout=12",
		"--strict",
	})
	if err != nil {
		t.Fatalf("parseDoctorFlags valid: %v", err)
	}
	if got.format != "json" || !got.strict || !got.opts.SkipDNS || !got.opts.SkipNTP {
		t.Fatalf("unexpected flags: %+v", got)
	}
	if got.opts.Domain != "example.com" || got.opts.NTPServer != "127.0.0.1:123" || got.opts.Timeout != 12*time.Second {
		t.Fatalf("unexpected option values: %+v", got.opts)
	}
	assertDoctorFlagErrors(t)
}

func assertDoctorFlagErrors(t *testing.T) {
	t.Helper()
	cases := [][]string{
		{"--format=xml"},
		{"--timeout=0"},
		{"--timeout=61"},
		{"--timeout=abc"},
		{"--unknown"},
	}
	for i := range cases {
		if _, err := parseDoctorFlags(cases[i]); err == nil {
			t.Fatalf("expected error for flags %v", cases[i])
		}
	}
}
