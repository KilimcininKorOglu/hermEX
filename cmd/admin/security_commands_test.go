package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestSecurityCommandsRegistered(t *testing.T) {
	expected := []string{
		"show-antispam", "set-antispam", "retrain-bayes",
		"set-greylist", "set-message-size", "set-outbound-rate",
		"set-global-gateway", "list-sender-rules", "add-sender-rule",
		"delete-sender-rule", "list-av-quarantine", "release-quarantine",
		"spam-history",
	}
	for idx := range expected {
		name := expected[idx]
		cmd, ok := lookup(name)
		if !ok || cmd.name != name {
			t.Errorf("lookup(%q) failed", name)
		}
	}
}

func TestParseAntispamFlags(t *testing.T) {
	var st directory.AntispamSettings
	flags := []string{
		"--kill-score=15", "--spf-fail=5", "--dkim-fail=4",
		"--dmarc-fail=6", "--bayes-weight=3", "--dmarc-smtp-reject=on",
	}
	for idx := range flags {
		if err := parseAntispamFlag(flags[idx], &st); err != nil {
			t.Fatalf("parseAntispamFlag(%q) failed: %v", flags[idx], err)
		}
	}
	if st.Threshold != 15 || st.SPFFail != 5 || st.DKIMFail != 4 || st.DMARCFail != 6 || st.BayesSpam != 3 || !st.DMARCSMTPReject {
		t.Errorf("parseAntispamFlags result: %+v", st)
	}

	if err := parseAntispamFlag("--unknown=bad", &st); err == nil {
		t.Error("parseAntispamFlag should fail on unknown option")
	}
}

func TestParseGreylistFlags(t *testing.T) {
	var timings directory.GreylistTimings
	flags := []string{"--delay=600", "--lifetime=172800", "--confirmed-ttl=2592000"}
	parseGreylistFlags(flags, &timings)
	if timings.MinDelay != 600 || timings.UnconfirmedTTL != 172800 || timings.ConfirmedTTL != 2592000 {
		t.Errorf("parseGreylistFlags = %+v", timings)
	}
}

func TestParseOutboundRateFlags(t *testing.T) {
	var s directory.OutboundSettings
	flags := []string{"--limit=1000", "--window=3600", "--enable"}
	parseOutboundRateFlags(flags, &s)
	if s.RecipientCap != 1000 || s.WindowSeconds != 3600 || !s.Enabled {
		t.Errorf("parseOutboundRateFlags = %+v", s)
	}

	disableFlags := []string{"--disable"}
	parseOutboundRateFlags(disableFlags, &s)
	if s.Enabled {
		t.Error("parseOutboundRateFlags wanted Enabled=false")
	}
}
