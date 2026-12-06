package backup

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"hermex/internal/directory"
)

// RetentionModes supported by BackupPolicy.
const (
	RetentionCountDays = "count_days"
	RetentionGFS       = "gfs"
)

// SelectRunsToPrune returns the subset of succeeded BackupRuns that exceed
// the policy's count/days or GFS retention quotas. Runs are evaluated newest
// first, and the newest succeeded backup run is never pruned.
func SelectRunsToPrune(p directory.BackupPolicy, runs []directory.BackupRun, now time.Time) []directory.BackupRun {
	succeeded := filterSucceededRuns(runs)
	if len(succeeded) <= 1 {
		return nil
	}
	sort.Slice(succeeded, func(i, j int) bool {
		if succeeded[i].FinishedAt != succeeded[j].FinishedAt {
			return succeeded[i].FinishedAt > succeeded[j].FinishedAt
		}
		return succeeded[i].ID > succeeded[j].ID
	})
	if strings.EqualFold(strings.TrimSpace(p.RetentionMode), RetentionGFS) {
		return selectGFSPrune(p, succeeded)
	}
	return selectCountDaysPrune(p, succeeded, now)
}

func filterSucceededRuns(runs []directory.BackupRun) []directory.BackupRun {
	var out []directory.BackupRun
	for _, r := range runs {
		if r.Status == "succeeded" && r.ObjectKey != "" {
			out = append(out, r)
		}
	}
	return out
}

func selectCountDaysPrune(p directory.BackupPolicy, desc []directory.BackupRun, now time.Time) []directory.BackupRun {
	var prune []directory.BackupRun
	var cutoffUnix int64
	if p.RetainDays > 0 {
		cutoffUnix = now.AddDate(0, 0, -p.RetainDays).Unix()
	}
	for i, r := range desc {
		if i == 0 {
			continue // never prune the most recent successful backup
		}
		overCount := p.RetainCount > 0 && i >= p.RetainCount
		overAge := cutoffUnix > 0 && r.FinishedAt > 0 && r.FinishedAt < cutoffUnix
		if overCount || overAge {
			prune = append(prune, r)
		}
	}
	return prune
}

func selectGFSPrune(p directory.BackupPolicy, desc []directory.BackupRun) []directory.BackupRun {
	loc, err := time.LoadLocation(p.Timezone)
	if err != nil {
		loc = time.UTC
	}
	keepIDs := make(map[int64]bool)
	keepIDs[desc[0].ID] = true // never prune newest backup

	markGFSSlots(desc, loc, p.GFSDaily, keepIDs, dayBucketKey)
	markGFSSlots(desc, loc, p.GFSWeekly, keepIDs, weekBucketKey)
	markGFSSlots(desc, loc, p.GFSMonthly, keepIDs, monthBucketKey)

	var prune []directory.BackupRun
	for _, r := range desc {
		if !keepIDs[r.ID] {
			prune = append(prune, r)
		}
	}
	return prune
}

func markGFSSlots(desc []directory.BackupRun, loc *time.Location, quota int, keepIDs map[int64]bool, keyFn func(time.Time) string) {
	if quota <= 0 {
		return
	}
	seen := make(map[string]bool)
	for _, r := range desc {
		ts := r.FinishedAt
		if ts <= 0 {
			ts = r.StartedAt
		}
		k := keyFn(time.Unix(ts, 0).In(loc))
		if seen[k] {
			continue
		}
		seen[k] = true
		keepIDs[r.ID] = true
		if len(seen) >= quota {
			return
		}
	}
}

func dayBucketKey(t time.Time) string {
	return t.Format("2006-01-02")
}

func weekBucketKey(t time.Time) string {
	yr, wk := t.ISOWeek()
	return fmt.Sprintf("%04d-W%02d", yr, wk)
}

func monthBucketKey(t time.Time) string {
	return t.Format("2006-01")
}
