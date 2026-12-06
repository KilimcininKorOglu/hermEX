package backup

import (
	"testing"
	"time"

	"hermex/internal/directory"
)

func TestSelectRunsToPruneCountAndDays(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	runs := []directory.BackupRun{
		{ID: 1, Status: "succeeded", ObjectKey: "k1", FinishedAt: now.AddDate(0, 0, -40).Unix()},
		{ID: 2, Status: "succeeded", ObjectKey: "k2", FinishedAt: now.AddDate(0, 0, -5).Unix()},
		{ID: 3, Status: "succeeded", ObjectKey: "k3", FinishedAt: now.AddDate(0, 0, -3).Unix()},
		{ID: 4, Status: "succeeded", ObjectKey: "k4", FinishedAt: now.AddDate(0, 0, -1).Unix()},
		{ID: 5, Status: "failed", ObjectKey: "", FinishedAt: now.Unix()},
	}
	pol := directory.BackupPolicy{
		RetentionMode: RetentionCountDays,
		RetainCount:   3,
		RetainDays:    30,
	}
	prune := SelectRunsToPrune(pol, runs, now)
	if len(prune) != 1 || prune[0].ID != 1 {
		t.Fatalf("prune = %+v, want [ID=1]", prune)
	}

	// Never delete the newest successful run even if it is older than RetainDays.
	oldOnly := []directory.BackupRun{
		{ID: 9, Status: "succeeded", ObjectKey: "k9", FinishedAt: now.AddDate(0, 0, -90).Unix()},
	}
	if got := SelectRunsToPrune(pol, oldOnly, now); len(got) != 0 {
		t.Fatalf("expected newest run to be preserved, got %+v", got)
	}
}

func TestSelectRunsToPruneGFS(t *testing.T) {
	// Multiple runs same day + multiple weeks/months.
	d := func(yr int, mo time.Month, day, hr int) int64 {
		return time.Date(yr, mo, day, hr, 0, 0, 0, time.UTC).Unix()
	}
	runs := []directory.BackupRun{
		{ID: 1, Status: "succeeded", ObjectKey: "k1", FinishedAt: d(2026, 10, 5, 2)},  // Oct month + W41
		{ID: 2, Status: "succeeded", ObjectKey: "k2", FinishedAt: d(2026, 11, 2, 2)},  // Nov W45
		{ID: 3, Status: "succeeded", ObjectKey: "k3", FinishedAt: d(2026, 12, 1, 2)},  // Dec W49
		{ID: 4, Status: "succeeded", ObjectKey: "k4", FinishedAt: d(2026, 12, 1, 14)}, // newer same day as 3 -> daily wins 4, monthly wins 4
		{ID: 5, Status: "succeeded", ObjectKey: "k5", FinishedAt: d(2026, 12, 6, 2)},  // Dec W49 newer
		{ID: 6, Status: "succeeded", ObjectKey: "k6", FinishedAt: d(2026, 12, 6, 14)}, // newest overall
	}
	pol := directory.BackupPolicy{
		RetentionMode: RetentionGFS,
		Timezone:      "UTC",
		GFSDaily:      2, // keeps ID 6 (Dec 6), ID 4 (Dec 1)
		GFSWeekly:     2, // keeps W49 (ID 6), W45 (ID 2)
		GFSMonthly:    3, // keeps Dec (ID 6), Nov (ID 2), Oct (ID 1)
	}
	prune := SelectRunsToPrune(pol, runs, time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC))
	// Kept IDs: 6, 4, 2, 1. Pruned: 5 (same day/week as 6) and 3 (same day as 4, same week/month as 6).
	if len(prune) != 2 {
		t.Fatalf("prune = %+v, want 2 items (IDs 5 and 3)", prune)
	}
	if prune[0].ID != 5 || prune[1].ID != 3 {
		t.Fatalf("prune IDs = [%d, %d], want [5, 3]", prune[0].ID, prune[1].ID)
	}
}
