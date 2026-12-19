package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestMailMergeSettingsCLIFlags(t *testing.T) {
	cur := directory.DefaultMailMergeSettings()
	got, err := applyMailMergeFlags([]string{
		"--enabled=on",
		"--allow-external=off",
		"--max-recipients=150",
		"--max-jobs=10",
		"--send-delay-ms=400",
	}, cur)
	if err != nil {
		t.Fatalf("applyMailMergeFlags valid: %v", err)
	}
	if !got.Enabled || got.AllowExternal || got.MaxRecipientsPerJob != 150 || got.MaxJobsPerDay != 10 || got.SendDelayMS != 400 {
		t.Fatalf("unexpected settings: %+v", got)
	}
	if _, err := applyMailMergeFlags([]string{"--max-recipients=0"}, cur); err == nil {
		t.Fatalf("expected error for zero max-recipients")
	}
	if _, err := applyMailMergeFlags([]string{"--send-delay-ms=999999"}, cur); err == nil {
		t.Fatalf("expected error for oversized delay")
	}
	if _, err := applyMailMergeFlags([]string{"--unknown=1"}, cur); err == nil {
		t.Fatalf("expected error for unknown flag")
	}
}
