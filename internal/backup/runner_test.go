package backup

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"hermex/internal/directory"
)

type fakeBackupDir struct {
	mu       sync.Mutex
	targets  map[int64]directory.BackupTarget
	policies map[int64]directory.BackupPolicy
	runs     map[int64]directory.BackupRun
	drills   map[int64]directory.BackupRestoreDrill
	nextRun  int64
	nextDr   int64
}

func newFakeBackupDir() *fakeBackupDir {
	return &fakeBackupDir{
		targets:  make(map[int64]directory.BackupTarget),
		policies: make(map[int64]directory.BackupPolicy),
		runs:     make(map[int64]directory.BackupRun),
		drills:   make(map[int64]directory.BackupRestoreDrill),
	}
}

func (f *fakeBackupDir) GetBackupTarget(id int64) (directory.BackupTarget, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	t, ok := f.targets[id]
	return t, ok, nil
}

func (f *fakeBackupDir) ListBackupPolicies() ([]directory.BackupPolicy, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []directory.BackupPolicy
	for _, p := range f.policies {
		out = append(out, p)
	}
	return out, nil
}

func (f *fakeBackupDir) GetBackupPolicy(id int64) (directory.BackupPolicy, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p, ok := f.policies[id]
	return p, ok, nil
}

func (f *fakeBackupDir) UpdateBackupTargetTestStatus(id int64, ok bool, errMsg string, testedAt int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	t := f.targets[id]
	t.LastTestOK, t.LastTestError, t.LastTestedAt = ok, errMsg, testedAt
	f.targets[id] = t
	return nil
}

func (f *fakeBackupDir) UpdateBackupPolicyScheduleState(id, nextRunAt, lastRunAt int64, status, errMsg string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := f.policies[id]
	p.NextRunAt, p.LastRunAt, p.LastStatus, p.LastError = nextRunAt, lastRunAt, status, errMsg
	f.policies[id] = p
	return nil
}

func (f *fakeBackupDir) InsertBackupRun(r directory.BackupRun) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextRun++
	r.ID = f.nextRun
	f.runs[r.ID] = r
	return r.ID, nil
}

func (f *fakeBackupDir) FinishBackupRun(r directory.BackupRun) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.runs[r.ID] = r
	return nil
}

func (f *fakeBackupDir) MarkBackupRunVerified(id, verifiedAt int64, ok bool, errMsg string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := f.runs[id]
	r.VerifiedAt, r.VerifyOK, r.VerifyError = verifiedAt, ok, errMsg
	f.runs[id] = r
	return nil
}

func (f *fakeBackupDir) MarkBackupRunsPruned(ids []int64, prunedAt int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, id := range ids {
		r := f.runs[id]
		r.Status, r.PrunedAt = "pruned", prunedAt
		f.runs[id] = r
	}
	return nil
}

func (f *fakeBackupDir) ListBackupRuns(flt directory.BackupRunFilter) ([]directory.BackupRun, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []directory.BackupRun
	for _, r := range f.runs {
		if flt.PolicyID > 0 && r.PolicyID != flt.PolicyID {
			continue
		}
		if flt.Status != "" && r.Status != flt.Status {
			continue
		}
		out = append(out, r)
	}
	return out, nil
}

func (f *fakeBackupDir) GetBackupRun(id int64) (directory.BackupRun, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.runs[id]
	return r, ok, nil
}

func (f *fakeBackupDir) UpdateBackupPolicyDrillState(id, nextRunAt, lastRunAt int64, status, errMsg string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := f.policies[id]
	p.DrillNextRunAt, p.DrillLastRunAt, p.DrillLastStatus, p.DrillLastError = nextRunAt, lastRunAt, status, errMsg
	f.policies[id] = p
	return nil
}

func (f *fakeBackupDir) InsertBackupRestoreDrill(dr directory.BackupRestoreDrill) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextDr++
	dr.ID = f.nextDr
	f.drills[dr.ID] = dr
	return dr.ID, nil
}

func (f *fakeBackupDir) FinishBackupRestoreDrill(dr directory.BackupRestoreDrill) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.drills[dr.ID] = dr
	return nil
}

func TestRunnerFullEncryptedCycleVerifyAndPrune(t *testing.T) {
	fake, runner, dst := setupTestRunner(t)
	ctx := context.Background()
	if err := runner.TestTarget(ctx, 1, time.Unix(100, 0)); err != nil {
		t.Fatalf("TestTarget: %v", err)
	}
	if !fake.targets[1].LastTestOK {
		t.Fatal("expected LastTestOK=true")
	}

	t1 := time.Date(2026, 12, 6, 2, 0, 0, 0, time.UTC)
	run1 := mustRunAndVerify(t, ctx, runner, t1)
	t2 := t1.Add(24 * time.Hour)
	run2, err := runner.RunPolicy(ctx, 1, "scheduled", t2)
	if err != nil {
		t.Fatalf("RunPolicy 2: %v", err)
	}
	if run2.Status != "succeeded" {
		t.Fatalf("unexpected run2: %+v", run2)
	}
	verifyPrunedRun1(t, fake, dst, run1, run2)
}

func mustRunAndVerify(t *testing.T, ctx context.Context, runner *Runner, ts time.Time) directory.BackupRun {
	t.Helper()
	run, err := runner.RunPolicy(ctx, 1, "scheduled", ts)
	if err != nil {
		t.Fatalf("RunPolicy 1: %v", err)
	}
	if run.Status != "succeeded" || run.SHA256 == "" || run.SizeBytes == 0 {
		t.Fatalf("unexpected run1: %+v", run)
	}
	ok, msg, err := runner.VerifyRun(ctx, run.ID, ts.Add(time.Minute))
	if err != nil || !ok || msg != "" {
		t.Fatalf("VerifyRun: ok=%v msg=%q err=%v", ok, msg, err)
	}
	return run
}

func setupTestRunner(t *testing.T) (*fakeBackupDir, *Runner, string) {
	t.Helper()
	fake := newFakeBackupDir()
	dst := t.TempDir()
	fake.targets[1] = directory.BackupTarget{
		ID: 1, Name: "offsite", Kind: "local", Enabled: true, LocalPath: dst,
		EncryptEnabled: true, EncryptPassphrase: "runner-secret-pass",
	}
	fake.policies[1] = directory.BackupPolicy{
		ID: 1, Name: "Nightly Full!", TargetID: 1, Scope: ScopeFull,
		Compression: CompressZstd, SchedulePreset: PresetDaily, Timezone: "UTC",
		RetentionMode: RetentionCountDays, RetainCount: 1, RetainDays: 30, Enabled: true,
	}
	runner := NewRunner(RunnerDeps{
		Dir: fake,
		DumpCommand: func(_ context.Context, _ string, _ bool, w io.Writer) error {
			_, err := w.Write([]byte("CREATE TABLE t(id INT);\n"))
			return err
		},
		StageMail: func(_ context.Context, dest string) error {
			if err := os.MkdirAll(filepath.Join(dest, "alice"), 0o700); err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(dest, "alice", "objects.sqlite3"), []byte("mail-db"), 0o600)
		},
	})
	return fake, runner, dst
}

func verifyPrunedRun1(t *testing.T, fake *fakeBackupDir, dst string, run1, run2 directory.BackupRun) {
	t.Helper()
	r1After, r1OK, r1Err := fake.GetBackupRun(run1.ID)
	if r1Err != nil || !r1OK || r1After.Status != "pruned" {
		t.Fatalf("run1 status = %q ok=%v err=%v, want pruned", r1After.Status, r1OK, r1Err)
	}
	if _, err := os.Stat(filepath.Join(dst, run1.ObjectKey)); !os.IsNotExist(err) {
		t.Fatalf("pruned object %s still exists on disk", run1.ObjectKey)
	}
	if _, err := os.Stat(filepath.Join(dst, run2.ObjectKey)); err != nil {
		t.Fatalf("kept object %s missing: %v", run2.ObjectKey, err)
	}
	if SlugName("Nightly Full!") != "nightly-full" {
		t.Fatalf("SlugName unexpected: %s", SlugName("Nightly Full!"))
	}
}
