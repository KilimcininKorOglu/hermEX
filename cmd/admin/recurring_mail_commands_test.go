package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestRecurringMailSettingsCLIFlags(t *testing.T) {
	cur := directory.DefaultRecurringMailSettings()
	got, err := applyRecurringMailFlags([]string{
		"--enabled=on",
		"--allow-external=off",
		"--max-rules=20",
		"--min-interval-min=30",
		"--max-recipients=60",
		"--approval-timeout-min=720",
	}, cur)
	if err != nil {
		t.Fatalf("applyRecurringMailFlags: %v", err)
	}
	if got.AllowExternal || got.MaxRulesPerUser != 20 || got.MinIntervalMinutes != 30 || got.MaxRecipientsPerRule != 60 || got.DefaultApprovalTimeoutMinutes != 720 {
		t.Fatalf("unexpected parsed flags: %+v", got)
	}
	if _, err := applyRecurringMailFlags([]string{"--min-interval-min=0"}, cur); err == nil {
		t.Fatal("expected min-interval-min=0 rejected")
	}
	if _, err := applyRecurringMailFlags([]string{"--approval-timeout-min=5"}, cur); err == nil {
		t.Fatal("expected approval-timeout-min=5 rejected")
	}
	if _, err := applyRecurringMailFlags([]string{"--bogus=on"}, cur); err == nil {
		t.Fatal("expected unknown flag rejected")
	}
}
