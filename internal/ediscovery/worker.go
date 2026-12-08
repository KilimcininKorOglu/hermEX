package ediscovery

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"hermex/internal/directory"
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
)

type cancelRegistry struct {
	mu    sync.Mutex
	funcs map[string]context.CancelFunc
}

func newCancelRegistry() *cancelRegistry {
	return &cancelRegistry{funcs: map[string]context.CancelFunc{}}
}

func (r *cancelRegistry) add(key string, fn context.CancelFunc) {
	r.mu.Lock()
	r.funcs[key] = fn
	r.mu.Unlock()
}

func (r *cancelRegistry) remove(key string) {
	r.mu.Lock()
	delete(r.funcs, key)
	r.mu.Unlock()
}

func (r *cancelRegistry) cancel(key string) {
	r.mu.Lock()
	fn := r.funcs[key]
	r.mu.Unlock()
	if fn != nil {
		fn()
	}
}

func jobKey(prefix string, id int64) string {
	return prefix + ":" + strconv.FormatInt(id, 10)
}

// Wake signals the background worker loop that new search or export work is queued.
func (m *Manager) Wake() {
	if m == nil || m.wakeCh == nil {
		return
	}
	select {
	case m.wakeCh <- struct{}{}:
	default:
	}
}

// CancelSearch cancels an in-flight search job running on this node.
func (m *Manager) CancelSearch(searchID int64) {
	if m != nil && m.cancels != nil {
		m.cancels.cancel(jobKey("search", searchID))
	}
}

// CancelExport cancels an in-flight export job running on this node.
func (m *Manager) CancelExport(exportID int64) {
	if m != nil && m.cancels != nil {
		m.cancels.cancel(jobKey("export", exportID))
	}
}

// Run claims pending searches and exports and prunes expired export packages until ctx is done.
func (m *Manager) Run(ctx context.Context) {
	if m == nil || m.dir == nil {
		return
	}
	if _, err := m.dir.ResetStaleRunningEDiscoveryJobs(m.nodeID); err != nil && m.logger != nil {
		m.logger.Warn(logging.Admin, "ediscovery.reset_stale.fail", logging.Fields{"node_id": m.nodeID, "err": err.Error()})
	}
	pollTicker := time.NewTicker(defaultWorkerPollWait)
	cleanupTicker := time.NewTicker(defaultCleanupInterval)
	defer pollTicker.Stop()
	defer cleanupTicker.Stop()

	for {
		m.drainQueuedWork(ctx)
		select {
		case <-ctx.Done():
			return
		case <-m.wakeCh:
		case <-pollTicker.C:
		case <-cleanupTicker.C:
			m.CleanupExpiredExports(ctx, time.Now())
		}
	}
}

func (m *Manager) drainQueuedWork(ctx context.Context) {
	for ctx.Err() == nil {
		didSearch := m.ProcessOneSearch(ctx)
		didExport := m.ProcessOneExport(ctx)
		if !didSearch && !didExport {
			return
		}
	}
}

// ProcessOneSearch claims and executes at most one pending compliance search job.
func (m *Manager) ProcessOneSearch(ctx context.Context) bool {
	s, claimed, err := m.dir.ClaimNextEDiscoverySearch(m.nodeID)
	if err != nil {
		if m.logger != nil {
			m.logger.Warn(logging.Admin, "ediscovery.claim_search.fail", logging.Fields{"err": err.Error()})
		}
		return false
	}
	if !claimed {
		return false
	}
	jobCtx, cancel := context.WithTimeout(ctx, defaultSearchTimeout)
	k := jobKey("search", s.ID)
	m.cancels.add(k, cancel)
	defer func() {
		m.cancels.remove(k)
		cancel()
	}()
	cErr := lifecycle.Contain(func() error {
		res := m.executeClaimedSearch(jobCtx, s)
		return m.dir.SaveEDiscoverySearchResults(res)
	})
	if cErr != nil {
		if errors.Is(cErr, lifecycle.ErrPanicked) {
			res := failSearchResult(s, m.nodeID, cErr)
			if saveErr := m.dir.SaveEDiscoverySearchResults(res); saveErr != nil && m.logger != nil {
				m.logger.Warn(logging.Admin, "ediscovery.panic_save_search.fail", logging.Fields{"id": s.ID, "err": saveErr.Error()})
			}
		} else if m.logger != nil {
			m.logger.Warn(logging.Admin, "ediscovery.save_search.fail", logging.Fields{"id": s.ID, "err": cErr.Error()})
		}
	}
	return true
}

func (m *Manager) executeClaimedSearch(ctx context.Context, s directory.EDiscoverySearch) directory.EDiscoverySearch {
	payload, err := m.RunSearchNow(ctx, SearchRequest{
		Query:                s.Query,
		ScopeType:            s.ScopeType,
		ScopeTargets:         s.ScopeTargets,
		CaseID:               s.CaseID,
		IncludePrimary:       s.IncludePrimary,
		IncludeArchive:       s.IncludeArchive,
		IncludePublicFolders: s.IncludePublicFolders,
		IncludeRecoverable:   s.IncludeRecoverable,
		IncludeVersions:      s.IncludeVersions,
		Deduplicate:          s.Deduplicate,
		PreviewLimit:         maxStoredResultItems,
	})
	if err != nil {
		if ctx.Err() != nil && errors.Is(err, context.Canceled) {
			s.Status = directory.EDiscoveryJobCancelled
			s.WorkerNodeID = m.nodeID
			s.ErrorSummary = "cancelled by administrator"
			return s
		}
		return failSearchResult(s, m.nodeID, err)
	}
	s.MailboxesTotal = len(payload.MailboxStats)
	s.MailboxesDone = len(payload.MailboxStats)
	s.ItemCount = payload.TotalMatched
	s.UniqueItemCount = payload.UniqueMatched
	s.TotalBytes = payload.TotalBytes
	s.UnindexedCount = int64(len(payload.Unindexed))
	if s.EstimateOnly {
		payload.Items = nil
	}
	rawJSON, jErr := json.Marshal(payload)
	if jErr != nil {
		return failSearchResult(s, m.nodeID, jErr)
	}
	s.ResultsJSON = string(rawJSON)
	s.Status = directory.EDiscoveryJobDone
	s.WorkerNodeID = m.nodeID
	s.ErrorSummary = ""
	return s
}

func failSearchResult(s directory.EDiscoverySearch, nodeID int, err error) directory.EDiscoverySearch {
	s.Status = directory.EDiscoveryJobFailed
	s.WorkerNodeID = nodeID
	s.ErrorSummary = err.Error()
	return s
}

// ProcessOneExport claims and builds at most one pending legal export job.
func (m *Manager) ProcessOneExport(ctx context.Context) bool {
	exp, claimed, err := m.dir.ClaimNextEDiscoveryExport(m.nodeID)
	if err != nil {
		if m.logger != nil {
			m.logger.Warn(logging.Admin, "ediscovery.claim_export.fail", logging.Fields{"err": err.Error()})
		}
		return false
	}
	if !claimed {
		return false
	}
	jobCtx, cancel := context.WithTimeout(ctx, defaultSearchTimeout)
	k := jobKey("export", exp.ID)
	m.cancels.add(k, cancel)
	defer func() {
		m.cancels.remove(k)
		cancel()
	}()
	cErr := lifecycle.Contain(func() error {
		res := m.RunExportJob(jobCtx, exp)
		return m.dir.SaveEDiscoveryExportResult(res)
	})
	if cErr != nil {
		if errors.Is(cErr, lifecycle.ErrPanicked) {
			res := failExportResult(exp, m.nodeID, cErr)
			if saveErr := m.dir.SaveEDiscoveryExportResult(res); saveErr != nil && m.logger != nil {
				m.logger.Warn(logging.Admin, "ediscovery.panic_save_export.fail", logging.Fields{"id": exp.ID, "err": saveErr.Error()})
			}
		} else if m.logger != nil {
			m.logger.Warn(logging.Admin, "ediscovery.save_export.fail", logging.Fields{"id": exp.ID, "err": cErr.Error()})
		}
	}
	return true
}

// CleanupExpiredExports deletes expired package bundles owned by this node under an advisory lock.
func (m *Manager) CleanupExpiredExports(ctx context.Context, now time.Time) {
	if m == nil || m.dir == nil || m.paths == nil {
		return
	}
	lockName := directory.NodeLockName(directory.LockEDiscoveryCleanup, m.nodeID)
	release, ok, err := m.dir.TryLock(ctx, lockName)
	if err != nil || !ok {
		return
	}
	defer release()

	expired, err := m.dir.ListExpiredEDiscoveryExports(m.nodeID, now)
	if err != nil {
		return
	}
	base := filepath.Clean(m.paths.EDiscoveryDir())
	for _, exp := range expired {
		m.cleanupOneExpiredExport(base, exp)
	}
}

func (m *Manager) cleanupOneExpiredExport(base string, exp directory.EDiscoveryExport) {
	targetDir := filepath.Clean(filepath.Join(base, filepath.Base(exp.ExportGUID)))
	if targetDir != base {
		if rmErr := os.RemoveAll(targetDir); rmErr != nil && m.logger != nil {
			m.logger.Warn(logging.Admin, "ediscovery.expire_rm.fail", logging.Fields{"dir": targetDir, "err": rmErr.Error()})
			return
		}
	}
	if mErr := m.dir.MarkEDiscoveryExportExpired(exp.ID); mErr != nil && m.logger != nil {
		m.logger.Warn(logging.Admin, "ediscovery.expire_mark.fail", logging.Fields{"id": exp.ID, "err": mErr.Error()})
	}
}
