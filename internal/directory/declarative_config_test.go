package directory

import (
	"testing"
	"time"
)

func TestDeclarativeBaselineCRUDAndValidation(t *testing.T) {
	d, db := freshDirectory(t)
	if db == nil {
		t.Fatal("expected non-nil db")
	}
	_, found, err := d.GetDeclarativeBaseline()
	mustNoErr(t, "get absent baseline", err)
	wantEq(t, "baseline initially absent", found, false)

	if err := d.SetDeclarativeBaseline(DeclarativeConfigBaseline{Format: "toml", ContentText: "x", SHA256: "abc"}); err == nil {
		t.Fatal("expected invalid format to be rejected")
	}
	if err := d.SetDeclarativeBaseline(DeclarativeConfigBaseline{Format: "yaml", ContentText: "", SHA256: "abc"}); err == nil {
		t.Fatal("expected empty content to be rejected")
	}

	b := DeclarativeConfigBaseline{
		Format:       "yaml",
		ContentText:  "apiVersion: hermex.io/v1\nkind: DeclarativeConfig\n",
		SHA256:       "deadbeef",
		PruneDefault: true,
		UpdatedBy:    "postmaster@hermex.test",
	}
	mustNoErr(t, "set baseline", d.SetDeclarativeBaseline(b))
	mustNoErr(t, "update drift count", d.UpdateDeclarativeBaselineDrift(3, 1700000500))

	got, found, err := d.GetDeclarativeBaseline()
	mustNoErr(t, "get saved baseline", err)
	wantEq(t, "baseline found", found, true)
	wantEq(t, "baseline format", got.Format, "yaml")
	wantEq(t, "baseline prune default", got.PruneDefault, true)
	wantEq(t, "baseline drift count", got.LastDriftCount, 3)
	wantEq(t, "baseline checked at", got.LastCheckedAt, int64(1700000500))

	deleted, err := d.DeleteDeclarativeBaseline()
	mustNoErr(t, "delete baseline", err)
	wantEq(t, "baseline deleted", deleted, true)
}

func TestDeclarativeRunsStatsAndPruning(t *testing.T) {
	d, db := freshDirectory(t)
	if db == nil {
		t.Fatal("expected non-nil db")
	}
	now := time.Now().UTC().Unix()
	mustNoErr(t, "seed baseline", d.SetDeclarativeBaseline(DeclarativeConfigBaseline{
		Format: "json", ContentText: `{"apiVersion":"hermex.io/v1"}`, SHA256: "1234", UpdatedBy: "ci",
	}))
	mustNoErr(t, "set drift", d.UpdateDeclarativeBaselineDrift(2, now))

	oldID, err := d.InsertDeclarativeConfigRun(DeclarativeConfigRun{
		Action: DeclActionPlan, TriggerType: "manual", Status: DeclStatusInSync,
		StartedAt: now - 3600, FinishedAt: now - 3599, DiffJSON: "[]",
	})
	mustNoErr(t, "insert old run", err)
	newID, err := d.InsertDeclarativeConfigRun(DeclarativeConfigRun{
		Action: DeclActionApply, TriggerType: "cli", Actor: "ci-bot", Format: "yaml",
		Creates: 1, Updates: 2, Status: DeclStatusApplied, Summary: "applied 3 changes",
		DiffJSON: `[{"resource":"transport_rules"}]`, StartedAt: now, FinishedAt: now + 1,
	})
	mustNoErr(t, "insert new run", err)

	stats, err := d.GetDeclarativeConfigStats()
	mustNoErr(t, "get stats", err)
	wantEq(t, "has baseline", stats.HasBaseline, true)
	wantEq(t, "last drift count", stats.LastDriftCount, 2)
	wantEq(t, "total runs", stats.TotalRuns, 2)

	pruned, err := d.PruneDeclarativeConfigRuns(now - 60)
	mustNoErr(t, "prune runs", err)
	wantEq(t, "pruned count", pruned, int64(1))
	runs, err := d.ListDeclarativeConfigRuns(10)
	mustNoErr(t, "list runs", err)
	wantEq(t, "remaining runs", len(runs), 1)
	wantEq(t, "remaining run id", runs[0].ID, newID)
	_, oldFound, err := d.GetDeclarativeConfigRun(oldID)
	mustNoErr(t, "get old run", err)
	wantEq(t, "old run removed", oldFound, false)
}
