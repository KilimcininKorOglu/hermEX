package migrateops

import (
	"context"
	"sync"
	"testing"
	"time"

	"hermex/internal/directory"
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
