package migrateops

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sync"
	"time"

	"hermex/internal/directory"
	"hermex/internal/lifecycle"
	"hermex/internal/objectstore"
)

const workerPollInterval = 2 * time.Second

// JobStore abstracts directory persistence for background IMAP migration jobs.
type JobStore interface {
	GetMigrationSettings() (directory.MigrationSettings, bool, error)
	GetFetchSettings() (directory.FetchSettings, bool, error)
	GetUser(email string) (directory.UserDetail, bool, error)
	ClaimNextMigrationJob() (directory.MigrationJob, bool, error)
	UpdateMigrationProgress(id int64, p directory.MigrationProgress) error
	FinishMigrationJob(id int64, status string, p directory.MigrationProgress, errSummary string) error
}

type nodeJobStore interface {
	ClaimNextMigrationJobForHomeserver(nodeID int) (directory.MigrationJob, bool, error)
}

type nodeStaleResetStore interface {
	ResetStaleRunningMigrationsForHomeserver(nodeID int) (int64, error)
}

// Manager executes queued IMAP migration jobs concurrently up to the live
// DB-configured MaxConcurrentJobs limit and supports instant cancellation.
type Manager struct {
	store      JobStore
	wakeCh     chan struct{}
	nodeID     int
	nodeScoped bool
	podMove    PodMoveDeps
	mu         sync.Mutex
	active     map[int64]context.CancelFunc
}

// SetPodMoveDeps installs bridge and directory lock dependencies for pod_move jobs.
func (m *Manager) SetPodMoveDeps(bridge PodMoveBridge, moveStore PodMoveStore) {
	m.mu.Lock()
	m.podMove = PodMoveDeps{
		Users:     m.store,
		MoveStore: moveStore,
		Bridge:    bridge,
	}
	m.mu.Unlock()
}

// SetNodeID restricts job claiming and startup stale recovery to the given backend pod ID.
func (m *Manager) SetNodeID(id int) {
	m.mu.Lock()
	m.nodeID = id
	m.nodeScoped = true
	m.mu.Unlock()
}

func (m *Manager) nodeScope() (int, bool) {
	m.mu.Lock()
	id, scoped := m.nodeID, m.nodeScoped
	m.mu.Unlock()
	return id, scoped
}

// NewManager constructs a migration worker manager backed by store.
func NewManager(store JobStore) *Manager {
	return &Manager{
		store:  store,
		wakeCh: make(chan struct{}, 1),
		active: map[int64]context.CancelFunc{},
	}
}

// Wake nudges the worker loop to inspect the queue immediately.
func (m *Manager) Wake() {
	select {
	case m.wakeCh <- struct{}{}:
	default:
	}
}

// Cancel stops an actively running migration job if present on this worker.
func (m *Manager) Cancel(jobID int64) {
	m.mu.Lock()
	cancel, ok := m.active[jobID]
	m.mu.Unlock()
	if ok && cancel != nil {
		cancel()
	}
}

// Run polls the migration job queue and runs claimed jobs until ctx expires.
func (m *Manager) Run(ctx context.Context) {
	if nodeID, scoped := m.nodeScope(); scoped {
		if resetter, ok := m.store.(nodeStaleResetStore); ok {
			if _, rErr := resetter.ResetStaleRunningMigrationsForHomeserver(nodeID); rErr != nil {
				log.Printf("migrateops: reset stale jobs for node %d: %v", nodeID, rErr)
			}
		}
	}
	ticker := time.NewTicker(workerPollInterval)
	defer ticker.Stop()
	for {
		m.fillSlots(ctx)
		select {
		case <-ctx.Done():
			return
		case <-m.wakeCh:
		case <-ticker.C:
		}
	}
}

func (m *Manager) currentLimits() directory.MigrationSettings {
	st, found, err := m.store.GetMigrationSettings()
	if err != nil || !found {
		return directory.MigrationSettings{
			MaxUploadBytes:    directory.DefaultMigrationMaxUploadBytes,
			MaxConcurrentJobs: directory.DefaultMigrationMaxConcurrent,
			IMAPBatchSize:     directory.DefaultMigrationIMAPBatchSize,
		}
	}
	return st
}

func (m *Manager) fillSlots(ctx context.Context) {
	cfg := m.currentLimits()
	for m.activeCount() < cfg.MaxConcurrentJobs {
		if ctx.Err() != nil {
			return
		}
		job, ok, err := m.claimNext()
		if err != nil || !ok {
			return
		}
		m.launchJob(ctx, job, cfg.IMAPBatchSize)
	}
}

func (m *Manager) claimNext() (directory.MigrationJob, bool, error) {
	if nodeID, scoped := m.nodeScope(); scoped {
		if njs, ok := m.store.(nodeJobStore); ok {
			return njs.ClaimNextMigrationJobForHomeserver(nodeID)
		}
	}
	return m.store.ClaimNextMigrationJob()
}

func (m *Manager) activeCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.active)
}

func (m *Manager) launchJob(parent context.Context, job directory.MigrationJob, batchSize int) {
	jobCtx, cancel := context.WithCancel(parent)
	m.mu.Lock()
	m.active[job.ID] = cancel
	m.mu.Unlock()
	go func() {
		defer m.cleanupActive(job.ID, cancel)
		if pErr := lifecycle.Contain(func() error {
			m.executeJob(jobCtx, job, batchSize)
			return nil
		}); pErr != nil {
			if fErr := m.store.FinishMigrationJob(job.ID, directory.MigrationStatusFailed, job.Progress, pErr.Error()); fErr != nil {
				return
			}
		}
	}()
}

func (m *Manager) cleanupActive(jobID int64, cancel context.CancelFunc) {
	cancel()
	m.mu.Lock()
	delete(m.active, jobID)
	m.mu.Unlock()
}

type jobOptsPayload struct {
	DryRun bool `json:"dry_run"`
}

func (m *Manager) executeJob(ctx context.Context, job directory.MigrationJob, batchSize int) {
	var prog directory.MigrationProgress
	var err error
	if job.Kind == directory.MigrationKindPodMove {
		m.mu.Lock()
		deps := m.podMove
		m.mu.Unlock()
		prog, err = RunPodMove(ctx, deps, job, func(p directory.MigrationProgress) {
			if uErr := m.store.UpdateMigrationProgress(job.ID, p); uErr != nil {
				return
			}
		})
	} else {
		prog, err = m.runIMAPJob(ctx, job, batchSize)
	}
	status := directory.MigrationStatusDone
	errMsg := ""
	if ctx.Err() != nil {
		status = directory.MigrationStatusCancelled
		errMsg = ctx.Err().Error()
	} else if err != nil {
		status = directory.MigrationStatusFailed
		errMsg = err.Error()
	}
	if fErr := m.store.FinishMigrationJob(job.ID, status, prog, errMsg); fErr != nil {
		return
	}
}

func (m *Manager) runIMAPJob(ctx context.Context, job directory.MigrationJob, batchSize int) (directory.MigrationProgress, error) {
	u, ok, err := m.store.GetUser(job.TargetEmail)
	if err != nil || !ok {
		if err != nil {
			return job.Progress, err
		}
		return job.Progress, fmt.Errorf("target user %q not found", job.TargetEmail)
	}
	st, err := objectstore.Open(u.Maildir)
	if err != nil {
		return job.Progress, fmt.Errorf("open target mailbox: %w", err)
	}
	defer func() {
		if cerr := st.Close(); cerr != nil {
			return
		}
	}()
	var opts jobOptsPayload
	if job.OptionsJSON != "" {
		if jErr := json.Unmarshal([]byte(job.OptionsJSON), &opts); jErr != nil {
			return job.Progress, fmt.Errorf("invalid job options: %w", jErr)
		}
	}
	allowInternal := m.allowInternalSources()
	cfg := IMAPSyncConfig{
		Host:          job.SourceHost,
		Port:          job.SourcePort,
		TLSMode:       job.SourceTLS,
		VerifyTLS:     job.SourceVerify,
		User:          job.SourceUser,
		Pass:          job.SourcePass,
		BatchSize:     batchSize,
		DryRun:        opts.DryRun,
		AllowInternal: allowInternal,
	}
	return SyncIMAP(ctx, st, cfg, func(p directory.MigrationProgress) {
		if uErr := m.store.UpdateMigrationProgress(job.ID, p); uErr != nil {
			return
		}
	})
}

func (m *Manager) allowInternalSources() bool {
	fs, found, err := m.store.GetFetchSettings()
	return err == nil && found && fs.AllowInternalSources
}
