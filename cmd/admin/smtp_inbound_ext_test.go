package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestSetRelaySettingsInboundFlags(t *testing.T) {
	st := directory.NormalizeRelaySettings(directory.RelaySettings{
		BackoffSeconds: 300,
		MaxAttempts:    10,
	})
	for _, arg := range []string{
		"--rrvs=off",
		"--rrvs-reject-unknown=on",
		"--no-soliciting=on",
		"--no-soliciting-keywords=com.example:ADV,org.test:BULK",
		"--xclient-trusted-cidrs=127.0.0.1/32,10.0.0.0/8",
		"--xclient-allow-login=on",
		"--greet-pause-ms=1500",
		"--greet-pause-exempt-cidrs=127.0.0.1/32",
	} {
		if err := parseRelaySettingFlag(arg, &st); err != nil {
			t.Fatalf("parseRelaySettingFlag(%q): %v", arg, err)
		}
	}
	if err := directory.ValidateRelaySettings(st); err != nil {
		t.Fatalf("ValidateRelaySettings: %v", err)
	}
	assertParsedInboundRelay(t, st)
	if err := parseRelaySettingFlag("--greet-pause-ms=bad", &st); err == nil {
		t.Fatal("expected error for invalid greet-pause-ms")
	}
}

func assertParsedInboundRelay(t *testing.T, st directory.RelaySettings) {
	t.Helper()
	if st.IsRRVSEnabled() || !st.RRVSRejectUnknown || !st.NoSolicitingEnabled {
		t.Fatalf("unexpected bool flags: %+v", st)
	}
	if len(st.NoSolicitingKeywords) != 2 || len(st.XClientTrustedCIDRs) != 2 {
		t.Fatalf("unexpected keyword/cidr lists: %+v", st)
	}
	if !st.XClientAllowLogin || st.GreetPauseMS != 1500 || len(st.GreetPauseExemptCIDRs) != 1 {
		t.Fatalf("unexpected login/greet_pause settings: %+v", st)
	}
}
