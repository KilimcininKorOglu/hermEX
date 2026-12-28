package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestApplyTeamOOOFlagsAndDecideArgs(t *testing.T) {
	assertTeamOOOFlagParsing(t)
	assertLeaveDecideArgParsing(t)
}

func assertTeamOOOFlagParsing(t *testing.T) {
	t.Helper()
	def := directory.DefaultTeamOOOSettings()
	got, err := applyTeamOOOFlags([]string{
		"--enabled=off",
		"--require-approval=off",
		"--auto-calendar=on",
		"--auto-oof=on",
		"--show-working-elsewhere=off",
		"--max-window-days=45",
		"--max-members=25",
		"--max-leave-days=15",
	}, def)
	if err != nil {
		t.Fatalf("applyTeamOOOFlags valid: %v", err)
	}
	if got.Enabled || got.RequireManagerApproval || !got.AutoEnableOOF || got.ShowWorkingElsewhere {
		t.Fatalf("unexpected bool flags: %+v", got)
	}
	if got.MaxWindowDays != 45 || got.MaxMembers != 25 || got.MaxLeaveDays != 15 {
		t.Fatalf("unexpected int flags: %+v", got)
	}
	if _, err := applyTeamOOOFlags([]string{"--max-window-days=2"}, def); err == nil {
		t.Fatal("expected bounds error for --max-window-days=2")
	}
}

func assertLeaveDecideArgParsing(t *testing.T) {
	t.Helper()
	if _, _, _, _, err := parseLeaveDecideArgs([]string{"5", "--decision=bogus"}); err == nil {
		t.Fatal("expected error for invalid decision")
	}
	id, dec, note, actor, err := parseLeaveDecideArgs([]string{"5", "--decision=approved", "--note=ok", "--actor=admin"})
	if err != nil || id != 5 || dec != "approved" || note != "ok" || actor != "admin" {
		t.Fatalf("unexpected decide args: id=%d dec=%s note=%s actor=%s err=%v", id, dec, note, actor, err)
	}
}
