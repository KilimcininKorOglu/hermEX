package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestMeetingPollSettingsCLIFlags(t *testing.T) {
	cur := directory.DefaultMeetingPollSettings()
	got, err := applyMeetingPollFlags([]string{
		"--enabled=on",
		"--allow-external=off",
		"--allow-open=off",
		"--allow-holds=on",
		"--allow-auto=off",
		"--max-active=25",
		"--max-slots=10",
		"--max-participants=40",
		"--expiry-days=7",
	}, cur)
	if err != nil {
		t.Fatalf("applyMeetingPollFlags: %v", err)
	}
	if got.AllowExternalVoters || got.AllowOpenVoting || got.AllowAutoSchedule || got.MaxSlotsPerPoll != 10 || got.DefaultExpiryDays != 7 {
		t.Fatalf("unexpected parsed flags: %+v", got)
	}
	if _, err := applyMeetingPollFlags([]string{"--max-slots=1"}, cur); err == nil {
		t.Fatal("expected max-slots=1 rejected")
	}
	if _, err := applyMeetingPollFlags([]string{"--expiry-days=0"}, cur); err == nil {
		t.Fatal("expected expiry-days=0 rejected")
	}
	if _, err := applyMeetingPollFlags([]string{"--bogus=on"}, cur); err == nil {
		t.Fatal("expected unknown flag rejected")
	}
}
