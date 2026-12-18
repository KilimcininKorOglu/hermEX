package main

import (
	"testing"
	"time"
)

func TestParseMessageTraceListArgsValidAndInvalid(t *testing.T) {
	opts, err := parseMessageTraceListArgs([]string{
		"--sender=alice@",
		"--recipient=bob@",
		"--message-id=<m1@test>",
		"--status=delivered",
		"--direction=internal",
		"--source=webmail",
		"--since=2026-12-01",
		"--until=2026-12-19T12:00:00Z",
		"--q=Report",
		"--limit=25",
		"--offset=5",
		"--json",
	})
	if err != nil {
		t.Fatalf("parseMessageTraceListArgs valid: %v", err)
	}
	wantSince := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC).Unix()
	wantUntil := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC).Unix()
	if !opts.asJSON || !opts.filter.AllScopes || opts.filter.Limit != 25 || opts.filter.Offset != 5 || opts.filter.Since != wantSince || opts.filter.Until != wantUntil {
		t.Fatalf("unexpected parsed opts: %+v", opts)
	}
	assertParseMessageTraceListRejectsBadInputs(t)
}

func assertParseMessageTraceListRejectsBadInputs(t *testing.T) {
	t.Helper()
	badCases := [][]string{
		{"--since=not-a-date"},
		{"--until=bad"},
		{"--limit=0"},
		{"--limit=5000"},
		{"--offset=-1"},
		{"--bogus=1"},
	}
	for i := range badCases {
		if opts, err := parseMessageTraceListArgs(badCases[i]); err == nil {
			t.Fatalf("expected error for %v, got opts=%+v", badCases[i], opts)
		}
	}
}

func TestParseMessageTraceSettingsAndPruneArgs(t *testing.T) {
	st, err := parseSetMessageTraceSettingsArgs([]string{"--enabled=false", "--retention-days=45"})
	if err != nil || st.Enabled || st.RetentionDays != 45 {
		t.Fatalf("parseSetMessageTraceSettingsArgs valid: st=%+v err=%v", st, err)
	}
	badSettings := [][]string{
		{"--enabled=true"},
		{"--retention-days=30"},
		{"--enabled=maybe", "--retention-days=30"},
		{"--enabled=true", "--retention-days=0"},
		{"--enabled=true", "--retention-days=9999"},
		{"--enabled=true", "--unknown=1"},
	}
	for i := range badSettings {
		if got, sErr := parseSetMessageTraceSettingsArgs(badSettings[i]); sErr == nil {
			t.Fatalf("expected settings error for %v, got %+v", badSettings[i], got)
		}
	}
	assertParseMessageTracePrune(t)
}

func assertParseMessageTracePrune(t *testing.T) {
	t.Helper()
	days, pErr := parsePruneMessageTraceDays([]string{"--older-than-days=14"})
	if pErr != nil || days != 14 {
		t.Fatalf("parsePruneMessageTraceDays valid: days=%d err=%v", days, pErr)
	}
	if defDays, dErr := parsePruneMessageTraceDays(nil); dErr != nil || defDays != 0 {
		t.Fatalf("parsePruneMessageTraceDays empty: days=%d err=%v", defDays, dErr)
	}
	if badDays, bErr := parsePruneMessageTraceDays([]string{"--older-than-days=0"}); bErr == nil {
		t.Fatalf("expected prune error for 0 days, got %d", badDays)
	}
	if badOpt, oErr := parsePruneMessageTraceDays([]string{"--bad=1"}); oErr == nil {
		t.Fatalf("expected prune error for unknown flag, got %d", badOpt)
	}
}
