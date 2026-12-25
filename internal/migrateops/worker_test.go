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

type cloudFakeJobStore struct {
	mu           sync.Mutex
	maildir      string
	endpoints    map[int64]directory.MigrationEndpoint
	jobs         []directory.MigrationJob
	itemMap      map[string]struct{ fid, oid int64 }
	recomputes   []int64
	cycleUpdates []string
}

func (c *cloudFakeJobStore) GetMigrationSettings() (directory.MigrationSettings, bool, error) {
	return directory.MigrationSettings{MaxUploadBytes: 1 << 20, MaxConcurrentJobs: 2, IMAPBatchSize: 20}, true, nil
}
func (c *cloudFakeJobStore) GetFetchSettings() (directory.FetchSettings, bool, error) {
	return directory.FetchSettings{AllowInternalSources: true}, true, nil
}
func (c *cloudFakeJobStore) GetUser(email string) (directory.UserDetail, bool, error) {
	return directory.UserDetail{Username: email, DomainID: 1, Maildir: c.maildir}, true, nil
}
func (c *cloudFakeJobStore) GetDomain(id int64) (directory.DomainDetail, bool, error) {
	return directory.DomainDetail{ID: id, Name: "hermex.test"}, true, nil
}
func (c *cloudFakeJobStore) ClaimNextMigrationJob() (directory.MigrationJob, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now().Unix()
	for i := range c.jobs {
		j := &c.jobs[i]
		if j.Status == directory.MigrationStatusPending && (j.NextSyncAt == 0 || j.NextSyncAt <= now) {
			j.Status = directory.MigrationStatusRunning
			return *j, true, nil
		}
	}
	return directory.MigrationJob{}, false, nil
}
func (c *cloudFakeJobStore) UpdateMigrationProgress(id int64, p directory.MigrationProgress) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := range c.jobs {
		if c.jobs[i].ID == id {
			c.jobs[i].Progress = p
		}
	}
	return nil
}
func (c *cloudFakeJobStore) FinishMigrationJob(id int64, status string, p directory.MigrationProgress, errSummary string) error {
	return c.FinishMigrationCycle(id, status, directory.MigrationPhaseCompleted, p, "", "", 0, errSummary)
}
func (c *cloudFakeJobStore) GetMigrationEndpointWithSecrets(id int64) (directory.MigrationEndpoint, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ep, ok := c.endpoints[id]
	return ep, ok, nil
}
func (c *cloudFakeJobStore) FinishMigrationCycle(id int64, status, phase string, p directory.MigrationProgress, wm, rep string, nextSync int64, errSum string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := range c.jobs {
		if c.jobs[i].ID == id {
			c.jobs[i].Status = status
			c.jobs[i].Phase = phase
			c.jobs[i].Progress = p
			c.jobs[i].WatermarkJSON = wm
			c.jobs[i].ReportJSON = rep
			c.jobs[i].NextSyncAt = nextSync
			c.jobs[i].ErrorSummary = errSum
			if status == directory.MigrationStatusCompleted {
				c.jobs[i].OAuthToken = ""
			}
		}
	}
	c.cycleUpdates = append(c.cycleUpdates, status+":"+phase)
	return nil
}
func (c *cloudFakeJobStore) RecomputeMigrationBatchStatus(batchID int64) error {
	c.mu.Lock()
	c.recomputes = append(c.recomputes, batchID)
	c.mu.Unlock()
	return nil
}
func (c *cloudFakeJobStore) LookupMigrationItem(_ int64, kind, sourceID string) (int64, int64, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.itemMap[kind+":"+sourceID]
	return v.fid, v.oid, ok, nil
}
func (c *cloudFakeJobStore) UpsertMigrationItem(_ int64, kind, sourceID string, fid, oid int64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.itemMap[kind+":"+sourceID] = struct{ fid, oid int64 }{fid: fid, oid: oid}
	return nil
}
func (c *cloudFakeJobStore) DeleteMigrationItem(_ int64, kind, sourceID string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.itemMap, kind+":"+sourceID)
	return nil
}

func TestManagerDeltaSyncAndCutoverOrchestration(t *testing.T) {
	_, port := startMockTLSIMAPServer(t, "orch-tok", 3001)
	maildir := seedMoveTestMailbox(t)
	ep := directory.MigrationEndpoint{
		ID: 5, Name: "IMAP OAuth", Provider: directory.MigrationProviderIMAPXOAUTH2,
		DomainID: 1, Host: "127.0.0.1", Port: port, TLSMode: "ssl", VerifyTLS: false,
		AuthMode: directory.MigrationAuthXOAUTH2, Enabled: true,
	}
	cs := &cloudFakeJobStore{
		maildir:   maildir,
		endpoints: map[int64]directory.MigrationEndpoint{5: ep},
		itemMap:   map[string]struct{ fid, oid int64 }{},
		jobs: []directory.MigrationJob{
			{
				ID: 101, Kind: directory.MigrationKindIMAPSync, Status: directory.MigrationStatusPending,
				Phase: directory.MigrationPhaseInitial, DomainID: 1, EndpointID: 5, BatchID: 44,
				TargetEmail: "alice@hermex.test", SourceHost: "127.0.0.1", SourcePort: port,
				SourceTLS: "ssl", SourceUser: "oauth@src.test", AuthMode: directory.MigrationAuthXOAUTH2,
				OAuthToken: "orch-tok", SyncIntervalMinutes: 15,
			},
		},
	}
	mgr := NewManager(cs)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	done1 := make(chan struct{})
	go func() {
		defer close(done1)
		mgr.Run(ctx)
	}()

	deadline := time.Now().Add(4 * time.Second)
	synced := waitForJobPhaseState(cs, 101, directory.MigrationStatusSynced, deadline)
	cancel()
	<-done1
	if !synced {
		cs.mu.Lock()
		jobsCopy := append([]directory.MigrationJob{}, cs.jobs...)
		cs.mu.Unlock()
		t.Fatalf("expected initial run to settle to synced, jobs=%+v", jobsCopy)
	}
	cs.mu.Lock()
	jobAfterDelta := cs.jobs[0]
	cs.mu.Unlock()
	if jobAfterDelta.Phase != directory.MigrationPhaseDelta || jobAfterDelta.NextSyncAt <= 0 || jobAfterDelta.WatermarkJSON == "" || jobAfterDelta.OAuthToken == "" {
		t.Fatalf("unexpected delta state: %+v", jobAfterDelta)
	}

	cs.mu.Lock()
	cs.jobs[0].Status = directory.MigrationStatusPending
	cs.jobs[0].Phase = directory.MigrationPhaseCutover
	cs.jobs[0].NextSyncAt = 0
	cs.mu.Unlock()
	mgr.Wake()

	ctx2, cancel2 := context.WithTimeout(context.Background(), 4*time.Second)
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		mgr.Run(ctx2)
	}()
	completed := waitForJobPhaseState(cs, 101, directory.MigrationStatusCompleted, time.Now().Add(4*time.Second))
	cancel2()
	<-done2
	if !completed {
		cs.mu.Lock()
		jobsCopy := append([]directory.MigrationJob{}, cs.jobs...)
		cs.mu.Unlock()
		t.Fatalf("expected cutover to settle to completed, jobs=%+v", jobsCopy)
	}
	cs.mu.Lock()
	finalJob := cs.jobs[0]
	recomps := append([]int64{}, cs.recomputes...)
	cs.mu.Unlock()
	if finalJob.Phase != directory.MigrationPhaseCompleted || finalJob.OAuthToken != "" || len(recomps) < 2 {
		t.Fatalf("unexpected cutover final state=%+v recomputes=%v", finalJob, recomps)
	}
}

func waitForJobPhaseState(cs *cloudFakeJobStore, id int64, wantStatus string, deadline time.Time) bool {
	for time.Now().Before(deadline) {
		cs.mu.Lock()
		for _, j := range cs.jobs {
			if j.ID == id && j.Status == wantStatus {
				cs.mu.Unlock()
				return true
			}
		}
		cs.mu.Unlock()
		time.Sleep(15 * time.Millisecond)
	}
	return false
}
