package directory

import (
	"testing"
	"time"
)

func TestBenchRunsCRUDAndEmptyList(t *testing.T) {
	d, _ := freshDirectory(t)
	empty, err := d.ListBenchRuns(10)
	mustNoErr(t, "ListBenchRuns empty", err)
	if empty == nil || len(empty) != 0 {
		t.Fatalf("empty ListBenchRuns = %#v, want non-nil empty slice", empty)
	}
	id := mustCreateTestBenchRun(t, d)
	assertBenchRunGetListDelete(t, d, id)
}

func mustCreateTestBenchRun(t *testing.T, d *SQLDirectory) int64 {
	t.Helper()
	now := time.Now().Unix()
	id, err := d.CreateBenchRun(BenchRun{
		RunID: "bench-test-1", Profile: "smoke", TargetSummary: "http=http://127.0.0.1:8149",
		ProtocolsJSON: `["jmap"]`, Workers: 2, DurationMS: 5000, Status: "completed", Verdict: "ok",
		CreatedBy: "admin@example.test", StartedAt: now, FinishedAt: now + 5, ReportJSON: `{"total_rps":42}`,
	})
	if err != nil || id == 0 {
		t.Fatalf("CreateBenchRun: id=%d err=%v", id, err)
	}
	return id
}

func assertBenchRunGetListDelete(t *testing.T, d *SQLDirectory, id int64) {
	t.Helper()
	got, ok, err := d.GetBenchRun(id)
	mustNoErr(t, "GetBenchRun", err)
	if !ok || got.RunID != "bench-test-1" || got.Workers != 2 {
		t.Fatalf("GetBenchRun: got=%+v ok=%t", got, ok)
	}
	list, err := d.ListBenchRuns(10)
	mustNoErr(t, "ListBenchRuns", err)
	if len(list) != 1 || list[0].ID != id {
		t.Fatalf("ListBenchRuns: list=%+v", list)
	}
	deleted, err := d.DeleteBenchRun(id)
	mustNoErr(t, "DeleteBenchRun", err)
	if !deleted {
		t.Fatalf("DeleteBenchRun returned false")
	}
	_, ok, err = d.GetBenchRun(id)
	mustNoErr(t, "GetBenchRun deleted", err)
	if ok {
		t.Fatalf("expected deleted row gone")
	}
}
