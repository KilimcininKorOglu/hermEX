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
	if err := parseGreylistFlags(flags, &timings); err != nil {
		t.Fatalf("parseGreylistFlags failed: %v", err)
	}
	if timings.MinDelay != 600 || timings.UnconfirmedTTL != 172800 || timings.ConfirmedTTL != 2592000 {
		t.Errorf("parseGreylistFlags = %+v", timings)
	}
	if err := parseGreylistFlags([]string{"--whitelist-days=30"}, &timings); err != nil {
		t.Fatalf("whitelist-days failed: %v", err)
	}
	if timings.ConfirmedTTL != 30*86400 {
		t.Errorf("ConfirmedTTL = %d, want %d", timings.ConfirmedTTL, 30*86400)
	}
}

func TestParseGreylistFlagsRejectsInvalid(t *testing.T) {
	for _, bad := range []string{"--bogus=1", "--delay=0", "--lifetime=-5", "--whitelist-days=abc"} {
		var timings directory.GreylistTimings
		if err := parseGreylistFlags([]string{bad}, &timings); err == nil {
			t.Errorf("parseGreylistFlags(%q) = %+v, want error", bad, timings)
		}
	}
}

func TestParseOutboundRateFlags(t *testing.T) {
	var s directory.OutboundSettings
	flags := []string{"--limit=1000", "--window=3600", "--enable"}
	if err := parseOutboundRateFlags(flags, &s); err != nil {
		t.Fatalf("parseOutboundRateFlags failed: %v", err)
	}
	if s.RecipientCap != 1000 || s.WindowSeconds != 3600 || !s.Enabled {
		t.Errorf("parseOutboundRateFlags = %+v", s)
	}

	if err := parseOutboundRateFlags([]string{"--disable"}, &s); err != nil || s.Enabled {
		t.Errorf("parseOutboundRateFlags disable = (enabled=%t, err=%v)", s.Enabled, err)
	}
}

func TestParseOutboundRateFlagsRejectsInvalid(t *testing.T) {
	for _, bad := range []string{"--limit=0", "--window=-1", "--unknown"} {
		var s directory.OutboundSettings
		if err := parseOutboundRateFlags([]string{bad}, &s); err == nil {
			t.Errorf("parseOutboundRateFlags(%q) = %+v, want error", bad, s)
		}
	}
}

func TestParseAntispamDMARCAndSpamHistoryLimit(t *testing.T) {
	var st directory.AntispamSettings
	if err := parseAntispamFlag("--dmarc-smtp-reject=true", &st); err != nil || !st.DMARCSMTPReject {
		t.Errorf("true failed: %v, %t", err, st.DMARCSMTPReject)
	}
	if err := parseAntispamFlag("--dmarc-smtp-reject=bogus", &st); err == nil {
		t.Error("expected error for --dmarc-smtp-reject=bogus")
	}

	limit, err := parseSpamHistoryLimit(nil)
	if err != nil || limit != 200 {
		t.Fatalf("default limit = (%d, %v), want 200", limit, err)
	}
	limit, err = parseSpamHistoryLimit([]string{"--limit=25"})
	if err != nil || limit != 25 {
		t.Fatalf("explicit limit = (%d, %v), want 25", limit, err)
	}
	for _, bad := range []string{"--limit=0", "--bogus=1"} {
		if got, bErr := parseSpamHistoryLimit([]string{bad}); bErr == nil {
			t.Errorf("parseSpamHistoryLimit(%q) = %d, want error", bad, got)
		}
	}
}
