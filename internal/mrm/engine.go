package mrm

import (
	"context"
	"fmt"
	"sync"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcfg"
)

// Runner executes Managed Folder Assistant passes against local-node mailboxes.
type Runner struct {
	dir    *directory.SQLDirectory
	nodeID int
	logger *logging.Logger
	clock  func() time.Time

	policyMu    sync.Mutex
	policyCache map[int64]*IndexedPolicy
}

// NewRunner creates an MRM engine bound to dir and the given cluster nodeID.
func NewRunner(dir *directory.SQLDirectory, nodeID int, logger *logging.Logger) *Runner {
	return &Runner{
		dir:    dir,
		nodeID: nodeID,
		logger: logger,
		clock:  time.Now,
	}
}

// SetClock overrides the wall-clock source for deterministic unit tests.
func (r *Runner) SetClock(fn func() time.Time) {
	if fn != nil {
		r.clock = fn
	}
}

// RunOnce scans eligible local mailboxes, evaluates retention/archive rules,
// executes due actions (or simulates when dryRun is enabled), and records the run.
func (r *Runner) RunOnce(ctx context.Context, triggerType, triggeredBy string, dryRunOverride *bool) (directory.MRMRun, error) {
	now := r.clock().UTC()
	settings, _, err := r.dir.GetMRMSettings()
	if err != nil {
		return directory.MRMRun{}, err
	}
	dryRun := settings.DryRun
	if dryRunOverride != nil {
		dryRun = *dryRunOverride
	}
	run := directory.MRMRun{
		NodeID:      r.nodeID,
		TriggerType: triggerType,
		TriggeredBy: triggeredBy,
		DryRun:      dryRun,
		Status:      "running",
		StartedAt:   now.Unix(),
	}
	runID, err := r.dir.CreateMRMRun(run)
	if err != nil {
		return directory.MRMRun{}, err
	}
	run.ID = runID

	r.executePass(ctx, now, settings.BatchSize, dryRun, &run)
	run.FinishedAt = r.clock().UTC().Unix()
	if run.Status == "running" {
		run.Status = "completed"
	}
	if fErr := r.dir.FinishMRMRun(run); fErr != nil {
		return run, fErr
	}
	return run, nil
}

func (r *Runner) executePass(ctx context.Context, now time.Time, batchSize int, dryRun bool, run *directory.MRMRun) {
	r.policyMu.Lock()
	r.policyCache = map[int64]*IndexedPolicy{}
	r.policyMu.Unlock()

	targets, err := r.dir.ListMRMTargetMailboxesForHomeserver(r.nodeID)
	if err != nil {
		run.Status = "failed"
		run.ErrorCount++
		run.LastError = err.Error()
		return
	}
	heldDirs, err := r.dir.HeldMaildirs(now)
	if err != nil {
		run.Status = "failed"
		run.ErrorCount++
		run.LastError = err.Error()
		return
	}
	for _, tgt := range targets {
		if ctx.Err() != nil {
			run.Status = "failed"
			run.LastError = ctx.Err().Error()
			return
		}
		r.processMailbox(tgt, now, batchSize, dryRun, heldDirs[tgt.Maildir], run)
	}
}

func (r *Runner) loadPolicy(policyID int64) (*IndexedPolicy, bool) {
	r.policyMu.Lock()
	defer r.policyMu.Unlock()
	if cached, ok := r.policyCache[policyID]; ok {
		return cached, cached != nil
	}
	pol, found, err := r.dir.GetRetentionPolicy(policyID)
	if err != nil || !found {
		r.policyCache[policyID] = nil
		return nil, false
	}
	ip := IndexPolicy(pol)
	r.policyCache[policyID] = ip
	return ip, true
}

func (r *Runner) processMailbox(tgt directory.MRMTargetMailbox, now time.Time, batchSize int, dryRun, litHold bool, run *directory.MRMRun) {
	ip, ok := r.loadPolicy(tgt.RetentionPolicyID)
	if !ok {
		return
	}
	st, err := objectstore.OpenExisting(tgt.Maildir)
	if err != nil {
		r.recordErr(run, fmt.Errorf("open primary %s: %w", tgt.Username, err))
		return
	}
	defer r.closeQuietly(st)

	run.MailboxesScanned++
	if !dryRun {
		r.syncMailboxFAI(st, ip.Policy, tgt.RetentionHold, tgt.HoldComment, run)
	}

	var archSt *objectstore.Store
	if tgt.ArchiveEnabled && tgt.ArchiveMaildir != "" && !dryRun {
		archSt, err = objectstore.OpenExisting(tgt.ArchiveMaildir)
		if err != nil {
			r.recordErr(run, fmt.Errorf("open archive %s: %w", tgt.Username, err))
		} else {
			defer r.closeQuietly(archSt)
		}
	}

	folders, err := st.ListFolders()
	if err != nil {
		r.recordErr(run, fmt.Errorf("list folders %s: %w", tgt.Username, err))
		return
	}
	for _, f := range folders {
		r.processFolder(st, archSt, tgt, ip, f.ID, now, batchSize, dryRun, litHold, run)
	}
}

func (r *Runner) syncMailboxFAI(st *objectstore.Store, pol directory.RetentionPolicy, hold bool, comment string, run *directory.MRMRun) {
	entries := make([]oxcfg.MRMTagEntry, len(pol.Tags))
	for i, t := range pol.Tags {
		entries[i] = oxcfg.MRMTagEntry{
			GUID: t.GUID, Name: t.Name, Type: t.TagType, Category: t.CategoryName,
			RetentionDays: t.RetentionDays, Action: t.Action, IsVisible: t.IsVisible,
		}
	}
	xmlBytes, err := oxcfg.BuildMRMConfigXML(pol.Name, hold, comment, entries)
	if err != nil {
		r.recordErr(run, err)
		return
	}
	if err := st.SyncMRMConfigFAI(xmlBytes); err != nil {
		r.recordErr(run, err)
	}
}

func (r *Runner) processFolder(
	st, archSt *objectstore.Store,
	tgt directory.MRMTargetMailbox,
	ip *IndexedPolicy,
	fid int64,
	now time.Time,
	batchSize int,
	dryRun, litHold bool,
	run *directory.MRMRun,
) {
	fs, err := st.GetFolderRetention(fid)
	if err != nil {
		r.recordErr(run, err)
		return
	}
	msgs, err := st.ListFolderMessagesForMRM(fid, batchSize)
	if err != nil {
		r.recordErr(run, err)
		return
	}
	for _, msg := range msgs {
		run.ItemsEvaluated++
		dec := EvaluateMessage(ip, fid, fs, msg, tgt.RetentionHold, now)
		if dec.HoldSkipped {
			run.ItemsHeldSkipped++
			continue
		}
		if !dryRun && dec.NeedsStampUpdate {
			r.applyComputedStamp(st, msg, dec, run)
		}
		if dec.ExecuteAction != "" {
			r.executeItemAction(st, archSt, tgt, fid, msg, dec.ExecuteAction, dryRun, litHold, run)
		}
	}
}

func (r *Runner) applyComputedStamp(st *objectstore.Store, msg objectstore.MRMMessageRow, dec Decision, run *directory.MRMRun) {
	next := buildUpdatedStamp(msg, dec)
	if err := st.SetMessageRetention(msg.MessageID, next); err != nil {
		r.recordErr(run, err)
	}
}

func buildUpdatedStamp(msg objectstore.MRMMessageRow, dec Decision) objectstore.RetentionStamp {
	next := msg.Stamp
	if next.StartDate.IsZero() {
		next.StartDate = messageStartTime(msg)
	}
	if dec.PolicyTag != nil {
		next.HasPolicyTag = true
		next.PolicyTag = dec.PolicyTag.GUID
		// #nosec G115 -- retention_days validated within 0..36500
		next.RetentionPeriod = int32(dec.PolicyTag.RetentionDays)
		next.RetentionDate = dec.RetentionDate
		if next.RetentionFlags&mapi.RetentionFlagExplicitTag == 0 {
			next.RetentionFlags |= mapi.RetentionFlagAutoTag
		}
	}
	if dec.ArchiveTag != nil {
		next.HasArchiveTag = true
		next.ArchiveTag = dec.ArchiveTag.GUID
		// #nosec G115 -- retention_days validated within 0..36500
		next.ArchivePeriod = int32(dec.ArchiveTag.RetentionDays)
		next.ArchiveDate = dec.ArchiveDate
	}
	return next
}

func (r *Runner) executeItemAction(
	st, archSt *objectstore.Store,
	tgt directory.MRMTargetMailbox,
	fid int64,
	msg objectstore.MRMMessageRow,
	action string,
	dryRun, litHold bool,
	run *directory.MRMRun,
) {
	switch action {
	case directory.RetentionActionMoveToArchive:
		r.execMoveToArchive(st, archSt, tgt, fid, msg, dryRun, run)
	case directory.RetentionActionMoveToDeletedItems:
		r.execMoveToDeletedItems(st, fid, msg.UID, msg.MessageID, dryRun, run)
	case directory.RetentionActionDeleteAndAllowRecovery:
		if !dryRun && st.SoftDeleteObject(msg.MessageID) != nil {
			r.recordErr(run, fmt.Errorf("soft delete msg %d failed", msg.MessageID))
			return
		}
		run.ItemsSoftDeleted++
	case directory.RetentionActionPermanentlyDelete:
		r.execPermanentDelete(st, fid, msg.MessageID, dryRun, litHold, run)
	case directory.RetentionActionMarkAsPastRetentionLimit:
		r.execMarkPastRetentionLimit(st, msg, dryRun, run)
	}
}

func (r *Runner) execMoveToDeletedItems(st *objectstore.Store, fid int64, uid uint32, msgID int64, dryRun bool, run *directory.MRMRun) {
	if fid == int64(mapi.PrivateFIDDeletedItems) {
		return
	}
	if !dryRun {
		moved, mvErr := st.MoveMessage(fid, uid, int64(mapi.PrivateFIDDeletedItems))
		if mvErr != nil || moved.ID == 0 {
			r.recordErr(run, fmt.Errorf("move to deleted items msg %d failed: %v", msgID, mvErr))
			return
		}
	}
	run.ItemsMovedDeleted++
}

func (r *Runner) execMarkPastRetentionLimit(st *objectstore.Store, msg objectstore.MRMMessageRow, dryRun bool, run *directory.MRMRun) {
	if dryRun {
		return
	}
	next := msg.Stamp
	next.RetentionFlags |= mapi.RetentionFlagNeedsRescan
	if err := st.SetMessageRetention(msg.MessageID, next); err != nil {
		r.recordErr(run, err)
	}
}

func (r *Runner) execMoveToArchive(st, archSt *objectstore.Store, tgt directory.MRMTargetMailbox, fid int64, msg objectstore.MRMMessageRow, dryRun bool, run *directory.MRMRun) {
	if !tgt.ArchiveEnabled || tgt.ArchiveMaildir == "" {
		return
	}
	if dryRun {
		run.ItemsArchived++
		return
	}
	if archSt == nil {
		return
	}
	rel, err := st.FolderRelPath(fid)
	if err != nil {
		r.recordErr(run, err)
		return
	}
	dstFID, err := archSt.EnsureArchiveFolderPath(rel)
	if err != nil {
		r.recordErr(run, err)
		return
	}
	quotaBytes := tgt.ArchiveQuotaKB * 1024
	r.enqueueArchiveWORM(st, tgt, fid, msg.UID, run)
	if _, err := objectstore.MoveMessageCrossStore(st, archSt, fid, msg.MessageID, dstFID, quotaBytes); err != nil {
		r.recordErr(run, err)
		return
	}
	run.ItemsArchived++
}

func (r *Runner) execPermanentDelete(st *objectstore.Store, fid, msgID int64, dryRun, litHold bool, run *directory.MRMRun) {
	queryHold := false
	if doc, err := st.StoreHoldDocument(msgID); err == nil {
		dec := objectstore.ResolveHoldDecision(st.Dir(), doc)
		if dec.Protected {
			litHold = true
			queryHold = dec.QueryHold
		}
	}
	if litHold {
		if !dryRun {
			if err := purgeHeldMRMItem(st, fid, msgID, queryHold); err != nil {
				r.recordErr(run, err)
				return
			}
		}
		run.ItemsHeldSkipped++
		return
	}
	if !dryRun {
		if err := st.DeleteObject(msgID); err != nil {
			r.recordErr(run, err)
			return
		}
	}
	run.ItemsPurged++
}

func purgeHeldMRMItem(st *objectstore.Store, fid, msgID int64, queryHold bool) error {
	if err := st.SoftDeleteObject(msgID); err != nil {
		return err
	}
	if queryHold {
		return st.PurgeToDiscoveryHold(fid, msgID)
	}
	return st.PurgeToHold(fid, msgID)
}

func (r *Runner) recordErr(run *directory.MRMRun, err error) {
	if err == nil {
		return
	}
	run.ErrorCount++
	if run.LastError == "" {
		run.LastError = err.Error()
	}
	if r.logger != nil {
		r.logger.Emit(logging.Event{
			Level:     logging.LevelWarn,
			Subsystem: logging.Admin,
			Name:      "mrm.error",
			Err:       err.Error(),
		})
	}
}

func (r *Runner) closeQuietly(st *objectstore.Store) {
	if err := st.Close(); err != nil && r.logger != nil {
		r.logger.Emit(logging.Event{
			Level:     logging.LevelWarn,
			Subsystem: logging.Admin,
			Name:      "mrm.close_store",
			Err:       err.Error(),
		})
	}
}
