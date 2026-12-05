package migrateops

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
)

type nodeScopedJobStore struct {
	mu           sync.Mutex
	resetCalls   []int
	claimedNodes []int
	jobs         []directory.MigrationJob
}

func (s *nodeScopedJobStore) GetMigrationSettings() (directory.MigrationSettings, bool, error) {
	return directory.MigrationSettings{MaxUploadBytes: 1 << 20, MaxConcurrentJobs: 1, IMAPBatchSize: 10}, true, nil
}

func (s *nodeScopedJobStore) GetFetchSettings() (directory.FetchSettings, bool, error) {
	return directory.FetchSettings{}, false, nil
}

func (s *nodeScopedJobStore) GetUser(string) (directory.UserDetail, bool, error) {
	return directory.UserDetail{}, false, nil
}

func (s *nodeScopedJobStore) ClaimNextMigrationJob() (directory.MigrationJob, bool, error) {
	return directory.MigrationJob{}, false, nil
}

func (s *nodeScopedJobStore) ClaimNextMigrationJobForHomeserver(nodeID int) (directory.MigrationJob, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.claimedNodes = append(s.claimedNodes, nodeID)
	for i := range s.jobs {
		if s.jobs[i].Status == directory.MigrationStatusPending && s.jobs[i].ID == int64(nodeID) {
			s.jobs[i].Status = directory.MigrationStatusRunning
			return s.jobs[i], true, nil
		}
	}
	return directory.MigrationJob{}, false, nil
}

func (s *nodeScopedJobStore) ResetStaleRunningMigrationsForHomeserver(nodeID int) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.resetCalls = append(s.resetCalls, nodeID)
	return 1, nil
}

func (s *nodeScopedJobStore) UpdateMigrationProgress(int64, directory.MigrationProgress) error {
	return nil
}

func (s *nodeScopedJobStore) FinishMigrationJob(id int64, status string, p directory.MigrationProgress, errSummary string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.jobs {
		if s.jobs[i].ID == id {
			s.jobs[i].Status = status
			s.jobs[i].Progress = p
			s.jobs[i].ErrorSummary = errSummary
		}
	}
	return nil
}

// TestManagerSetNodeIDScopesClaimAndStaleReset verifies SetNodeID resets only its node's stale jobs and claims only matching node jobs.
func TestManagerSetNodeIDScopesClaimAndStaleReset(t *testing.T) {
	st := &nodeScopedJobStore{
		jobs: []directory.MigrationJob{
			{ID: 1, TargetEmail: "a@pod1.test", Status: directory.MigrationStatusPending},
			{ID: 2, TargetEmail: "b@pod2.test", Status: directory.MigrationStatusPending},
		},
	}
	mgr := NewManager(st)
	mgr.SetNodeID(2)

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	mgr.Run(ctx)

	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.resetCalls) != 1 || st.resetCalls[0] != 2 {
		t.Fatalf("resetCalls = %v, want [2]", st.resetCalls)
	}
	if len(st.claimedNodes) == 0 || st.claimedNodes[0] != 2 {
		t.Fatalf("claimedNodes = %v, want node 2", st.claimedNodes)
	}
	if st.jobs[0].Status != directory.MigrationStatusPending {
		t.Fatalf("pod 1 job status = %q, want unchanged pending", st.jobs[0].Status)
	}
	if st.jobs[1].Status == directory.MigrationStatusPending {
		t.Fatalf("pod 2 job status remained pending; expected claimed")
	}
}

type fakePodMoveDeps struct {
	mu           sync.Mutex
	user         directory.UserDetail
	failCommit   bool
	locks        int
	releases     int
	aborts       int
	commits      int
	stagedBodies [][]byte
	movedTo      int
	sessionsDel  int
}

func (f *fakePodMoveDeps) GetUser(string) (directory.UserDetail, bool, error) {
	return f.user, f.user.Username != "", nil
}

func (f *fakePodMoveDeps) AcquireMailboxMoveLock(string, int64, int, int, time.Duration) error {
	f.mu.Lock()
	f.locks++
	f.mu.Unlock()
	return nil
}

func (f *fakePodMoveDeps) ReleaseMailboxMoveLock(string, int64) error {
	f.mu.Lock()
	f.releases++
	f.mu.Unlock()
	return nil
}

func (f *fakePodMoveDeps) CompleteMailboxMove(_ string, _ int, dst int, _ int64) error {
	f.mu.Lock()
	f.movedTo = dst
	f.mu.Unlock()
	return nil
}

func (f *fakePodMoveDeps) DeleteWebmailSessionsFor(string) (int64, error) {
	f.mu.Lock()
	f.sessionsDel++
	f.mu.Unlock()
	return 1, nil
}

func (f *fakePodMoveDeps) ProvisionRemoteMailbox(int, string) error { return nil }

func (f *fakePodMoveDeps) AdminMoveStageStream(_ context.Context, _ int, _ string, _ string, r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	f.mu.Lock()
	f.stagedBodies = append(f.stagedBodies, b)
	f.mu.Unlock()
	return nil
}

func (f *fakePodMoveDeps) AdminMoveCommit(context.Context, int, string, string) (podbridge.MoveCommitResp, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.commits++
	if f.failCommit {
		return podbridge.MoveCommitResp{}, errors.New("injected verify failure")
	}
	return podbridge.MoveCommitResp{Folders: 3, Messages: 5}, nil
}

func (f *fakePodMoveDeps) AdminMoveAbort(context.Context, int, string, string) error {
	f.mu.Lock()
	f.aborts++
	f.mu.Unlock()
	return nil
}

func seedMoveTestMailbox(t *testing.T) string {
	t.Helper()
	maildir := filepath.Join(t.TempDir(), "alice")
	st, err := objectstore.Open(maildir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte("Subject: MoveMe\r\n\r\nhi\r\n"), time.Now(), 0); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	return maildir
}

func assertPodMoveRollback(t *testing.T, maildir string, job directory.MigrationJob) {
	t.Helper()
	deps := &fakePodMoveDeps{
		user:       directory.UserDetail{Username: "alice@move.test", Maildir: maildir, Homeserver: 0},
		failCommit: true,
	}
	if _, rErr := RunPodMove(context.Background(), PodMoveDeps{
		Users: deps, MoveStore: deps, Bridge: deps, SkipDrain: true,
	}, job, nil); rErr == nil {
		t.Fatal("expected rollback error when commit fails")
	}
	if deps.aborts != 1 || deps.releases != 1 || deps.movedTo != 0 {
		t.Fatalf("rollback state = (aborts=%d releases=%d movedTo=%d), want (1,1,0)", deps.aborts, deps.releases, deps.movedTo)
	}
	if _, sErr := os.Stat(maildir); sErr != nil {
		t.Fatalf("source maildir removed despite rollback: %v", sErr)
	}
}

func assertPodMoveSuccessAndCleanup(t *testing.T, maildir string, job directory.MigrationJob) {
	t.Helper()
	deps := &fakePodMoveDeps{user: directory.UserDetail{Username: "alice@move.test", Maildir: maildir, Homeserver: 0}}
	prog, okErr := RunPodMove(context.Background(), PodMoveDeps{
		Users: deps, MoveStore: deps, Bridge: deps, SkipDrain: true,
	}, job, nil)
	if okErr != nil {
		t.Fatalf("RunPodMove success err: %v", okErr)
	}
	if deps.movedTo != 1 || deps.commits != 1 || len(deps.stagedBodies) != 2 || deps.sessionsDel != 1 {
		t.Fatalf("success state = (movedTo=%d commits=%d stages=%d sessionsDel=%d)", deps.movedTo, deps.commits, len(deps.stagedBodies), deps.sessionsDel)
	}
	if prog.CopiedItems != 5 || prog.FoldersTotal != 3 {
		t.Fatalf("prog = %+v, want CopiedItems=5 FoldersTotal=3", prog)
	}
	if _, sErr := os.Stat(maildir); !errors.Is(sErr, os.ErrNotExist) {
		t.Fatalf("expected source maildir removed after keep_source=false, got err=%v", sErr)
	}
}

func TestRunPodMoveStagesRollbackAndCleanup(t *testing.T) {
	maildir := seedMoveTestMailbox(t)
	optsRaw, err := json.Marshal(PodMoveOptions{SourceNode: 0, TargetNode: 1, KeepSource: false})
	if err != nil {
		t.Fatal(err)
	}
	job := directory.MigrationJob{ID: 7, Kind: directory.MigrationKindPodMove, TargetEmail: "alice@move.test", OptionsJSON: string(optsRaw)}
	assertPodMoveRollback(t, maildir, job)
	assertPodMoveSuccessAndCleanup(t, maildir, job)
}
