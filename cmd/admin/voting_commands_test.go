package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestVotingButtonFlagsValidation(t *testing.T) {
	cur := directory.DefaultVotingButtonSettings()
	next, err := applyVotingButtonFlags([]string{
		"--enabled=on", "--allow-custom=off", "--allow-external-tnef=on",
		"--allow-comment=on", "--max-options=6", "--max-option-len=45", "--max-comment-len=300",
	}, cur)
	if err != nil {
		t.Fatalf("applyVotingButtonFlags: %v", err)
	}
	if !next.Enabled || next.AllowCustomOptions || !next.AllowExternalTNEF || next.MaxOptions != 6 {
		t.Fatalf("next = %+v", next)
	}
	if _, err := applyVotingButtonFlags([]string{"--max-options=1"}, cur); err == nil {
		t.Fatal("expected bounds error")
	}
	if _, err := applyVotingButtonFlags([]string{"--unknown=1"}, cur); err == nil {
		t.Fatal("expected unknown flag error")
	}
}
