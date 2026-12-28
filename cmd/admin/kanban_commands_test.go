package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestApplyKanbanFlags(t *testing.T) {
	def := directory.DefaultKanbanSettings()
	got, err := applyKanbanFlags([]string{
		"--enabled=off",
		"--sync-flag=off",
		"--include-flagged=off",
		"--todo-label=Next",
		"--waiting-label=Hold",
		"--done-label=Closed",
		"--max-items=120",
	}, def)
	if err != nil {
		t.Fatalf("applyKanbanFlags valid: %v", err)
	}
	if got.Enabled || got.SyncFollowupFlag || got.IncludeFlagged {
		t.Fatalf("unexpected bool flags: %+v", got)
	}
	if got.TodoLabel != "Next" || got.WaitingLabel != "Hold" || got.DoneLabel != "Closed" || got.MaxItems != 120 {
		t.Fatalf("unexpected label/limit flags: %+v", got)
	}
	assertKanbanFlagErrors(t, def)
}

func assertKanbanFlagErrors(t *testing.T, def directory.KanbanSettings) {
	t.Helper()
	cases := [][]string{
		{"--max-items=5"},
		{"--max-items=999"},
		{"--todo-label="},
		{"--todo-label=Dup", "--waiting-label=dup"},
		{"--unknown=1"},
	}
	for i := range cases {
		if _, err := applyKanbanFlags(cases[i], def); err == nil {
			t.Fatalf("expected error for flags %v", cases[i])
		}
	}
}
