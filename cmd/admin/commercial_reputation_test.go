package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestCommercialAntispamAndDNSBLCLIFlags(t *testing.T) {
	assertAntispamCLIFlags(t)
	assertDNSBLProviderKeyCLIFlags(t)
}

func assertAntispamCLIFlags(t *testing.T) {
	t.Helper()
	var st directory.AntispamSettings
	for _, arg := range []string{
		"--spamhaus-dqs-key=cliDqs1",
		"--abuseipdb-key=cliAbuse2",
		"--abuseipdb-hit=5",
		"--abuseipdb-min-score=80",
		"--virustotal-key=cliVT3",
		"--virustotal-hit=6",
		"--virustotal-min-malicious=3",
	} {
		if err := parseAntispamFlag(arg, &st); err != nil {
			t.Fatalf("parseAntispamFlag(%q): %v", arg, err)
		}
	}
	assertAntispamCLIState(t, st)
	if err := parseAntispamFlag("--clear-abuseipdb-key", &st); err != nil {
		t.Fatalf("clear abuse key: %v", err)
	}
	if st.AbuseIPDBAPIKey != "" || st.SpamhausDQSKey != "cliDqs1" {
		t.Fatalf("selective clear failed: %+v", st)
	}
	if keyStateLabel(true) != "set" || keyStateLabel(false) != "unset" {
		t.Fatal("unexpected keyStateLabel")
	}
}

func assertAntispamCLIState(t *testing.T, st directory.AntispamSettings) {
	t.Helper()
	want := directory.AntispamSettings{
		SpamhausDQSKey:         "cliDqs1",
		AbuseIPDBAPIKey:        "cliAbuse2",
		AbuseIPDBHit:           5,
		AbuseIPDBMinScore:      80,
		VirusTotalAPIKey:       "cliVT3",
		VirusTotalHit:          6,
		VirusTotalMinMalicious: 3,
	}
	if st != want {
		t.Fatalf("unexpected antispam CLI struct: got=%+v want=%+v", st, want)
	}
}

func assertDNSBLProviderKeyCLIFlags(t *testing.T) {
	t.Helper()
	var p directory.DNSBLProvider
	if err := applyDNSBLProviderFlags(&p, []string{"--query-key=provKey99"}); err != nil {
		t.Fatalf("applyDNSBLProviderFlags set: %v", err)
	}
	if p.QueryKey != "provKey99" {
		t.Fatalf("got query key %q", p.QueryKey)
	}
	if err := applyDNSBLProviderFlags(&p, []string{"--clear-query-key"}); err != nil {
		t.Fatalf("applyDNSBLProviderFlags clear: %v", err)
	}
	if p.QueryKey != "" {
		t.Fatalf("expected cleared query key, got %q", p.QueryKey)
	}
}
