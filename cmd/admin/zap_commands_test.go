package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestParseZAPRunArgsValidAndInvalid(t *testing.T) {
	opts, err := parseZAPRunArgs([]string{
		"--action=soft_delete",
		"--scope=domain",
		"--domain-id=3",
		"--message-id=<phish@bad.test>",
		"--sender=bad.test",
		"--url=evil.example/login",
		"--attachment-sha256=deadbeef",
		"--lookback-hours=24",
		"--include-deleted",
		"--dry-run",
		"--reason=campaign",
		"--json",
	})
	if err != nil {
		t.Fatalf("parseZAPRunArgs valid: %v", err)
	}
	if !opts.asJSON || !opts.req.DryRun || opts.req.Action != directory.ZAPActionSoftDelete || opts.req.ScopeDomainID != 3 || opts.req.Criteria.LookbackHours != 24 || !opts.req.Criteria.IncludeDeleted {
		t.Fatalf("unexpected opts: %+v", opts)
	}
	bad := [][]string{
		{},
		{"--domain-id=0"},
		{"--org-id=-1"},
		{"--lookback-hours=9999"},
		{"--sender=a@b.test", "--bogus=1"},
	}
	for i := range bad {
		if got, bErr := parseZAPRunArgs(bad[i]); bErr == nil {
			t.Fatalf("expected error for %v, got %+v", bad[i], got)
		}
	}
}

func TestParseZAPJobsSettingsAndClamAVArgs(t *testing.T) {
	assertParseZAPJobsArgs(t)
	assertParseZAPSettingsArgs(t)
	assertParseZAPClamAVArgs(t)
}

func assertParseZAPJobsArgs(t *testing.T) {
	t.Helper()
	jobs, err := parseZAPJobsArgs([]string{"--status=completed", "--limit=25", "--offset=5", "--json"})
	if err != nil || !jobs.asJSON || jobs.filter.Limit != 25 || jobs.filter.Offset != 5 || jobs.filter.Status != "completed" {
		t.Fatalf("parseZAPJobsArgs valid: %+v err=%v", jobs, err)
	}
	if bad, bErr := parseZAPJobsArgs([]string{"--limit=999"}); bErr == nil {
		t.Fatalf("expected limit error, got %+v", bad)
	}
}

func assertParseZAPSettingsArgs(t *testing.T) {
	t.Helper()
	st := directory.ZAPSettings{Enabled: true, AutoClamAVEnabled: true, DefaultAction: directory.ZAPActionQuarantine, LookbackHours: 48, PollIntervalSeconds: 300}
	if sErr := applyZAPSettingsFlag(&st, "--auto-clamav=false"); sErr != nil || st.AutoClamAVEnabled {
		t.Fatalf("auto-clamav flag failed: %+v err=%v", st, sErr)
	}
	if sErr := applyZAPSettingsFlag(&st, "--default-action=invalid"); sErr == nil {
		t.Fatalf("expected invalid default-action error")
	}
}

func assertParseZAPClamAVArgs(t *testing.T) {
	t.Helper()
	hours, dry, asJSON, cErr := parseZAPClamAVScanArgs([]string{"--lookback-hours=12", "--dry-run", "--json"})
	if cErr != nil || hours != 12 || !dry || !asJSON {
		t.Fatalf("parseZAPClamAVScanArgs: h=%d dry=%v json=%v err=%v", hours, dry, asJSON, cErr)
	}
	if h, d, j, cErr := parseZAPClamAVScanArgs([]string{"--lookback-hours=0"}); cErr == nil {
		t.Fatalf("expected lookback error, got %d %v %v", h, d, j)
	}
}

func TestParseDecidePhishingZAPOptions(t *testing.T) {
	opts, err := parseDecidePhishingOpts([]string{"--note=confirmed", "--block-sender", "--retrain-bayes", "--zap", "--zap-action=soft_delete", "--zap-scope=all"})
	if err != nil {
		t.Fatalf("parseDecidePhishingOpts valid: %v", err)
	}
	if opts.note != "confirmed" || !opts.block || !opts.retrain || !opts.triggerZAP || opts.zapAction != "soft_delete" || opts.zapScope != "all" {
		t.Fatalf("unexpected phishing opts: %+v", opts)
	}
	if bad, bErr := parseDecidePhishingOpts([]string{"--unknown"}); bErr == nil {
		t.Fatalf("expected error for unknown option, got %+v", bad)
	}
}
