package replication

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/podbridge"
)

const (
	switchoverLockTTL = 60 * time.Second
	switchoverDrain   = 150 * time.Millisecond
)

// Switchover performs a planned zero-data-loss active role swap to targetNode.
func (e *Engine) Switchover(ctx context.Context, storeKey string, targetNode int, actor string) (directory.DAGFailoverEvent, error) {
	if e == nil || e.Dir == nil || e.Bridge == nil {
		return directory.DAGFailoverEvent{}, errors.New("replication: engine unavailable")
	}
	copies, err := e.Dir.GetDAGCopiesForStore(storeKey)
	if err != nil {
		return directory.DAGFailoverEvent{}, err
	}
	act, target, err := findActiveAndTargetCopy(copies, targetNode)
	if err != nil {
		return directory.DAGFailoverEvent{}, err
	}
	if e.Router != nil && !e.Router.IsNodeRoutable(act.NodeID) {
		return directory.DAGFailoverEvent{}, fmt.Errorf("replication: active node %d is unhealthy; use failover instead", act.NodeID)
	}
	if target.CopyStatus == directory.DAGCopyFenced || target.CopyStatus == directory.DAGCopyFailed {
		return directory.DAGFailoverEvent{}, fmt.Errorf("replication: target copy on node %d is %s; reseed first", targetNode, target.CopyStatus)
	}
	return e.executeSwitchover(ctx, storeKey, act, targetNode, actor)
}

func (e *Engine) executeSwitchover(
	ctx context.Context,
	storeKey string,
	act directory.DAGStoreCopy,
	targetNode int,
	actor string,
) (directory.DAGFailoverEvent, error) {
	lockUser := lockSubjectForCopy(act)
	if lockUser != "" {
		if err := e.Dir.AcquireMailboxMoveLock(lockUser, 0, act.NodeID, targetNode, switchoverLockTTL); err != nil {
			return directory.DAGFailoverEvent{}, err
		}
		defer e.releaseCutoverLockBestEffort(lockUser)
		if revokedN, err := e.Dir.DeleteWebmailSessionsFor(lockUser); err != nil {
			return directory.DAGFailoverEvent{}, err
		} else if revokedN > 0 {
			e.info("dag.switchover.sessions_revoked", lockUser, targetNode)
		}
	}
	if err := sleepContext(ctx, switchoverDrain); err != nil {
		return directory.DAGFailoverEvent{}, err
	}
	syncedCN, syncedBytes, err := e.SyncStoreCopies(ctx, storeKey, targetNode, false)
	if err != nil {
		return directory.DAGFailoverEvent{}, fmt.Errorf("replication: final switchover sync failed: %w", err)
	}
	e.info(fmt.Sprintf("dag.switchover.final_sync cn=%d bytes=%d", syncedCN, syncedBytes), storeKey, targetNode)
	ev, err := e.Dir.PromoteDAGCopy(storeKey, targetNode, act.Generation, "switchover", "planned switchover", actor)
	if err != nil {
		return directory.DAGFailoverEvent{}, err
	}
	if e.Router != nil {
		if rErr := e.Router.Refresh(); rErr != nil {
			e.warn("dag.router_refresh.fail", storeKey, targetNode, rErr)
		}
	}
	return ev, nil
}

func lockSubjectForCopy(c directory.DAGStoreCopy) string {
	if c.StoreKind == directory.DAGStorePrimary || c.StoreKind == directory.DAGStoreArchive {
		return c.OwnerRef
	}
	return ""
}

func (e *Engine) releaseCutoverLockBestEffort(email string) {
	if err := e.Dir.ReleaseMailboxMoveLock(email, 0); err != nil {
		e.warn("dag.unlock.fail", email, e.NodeID, err)
	}
}

func sleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Failover promotes a passive replica on targetNode during an active pod outage.
// When targetNode < 0, Best Copy Selection selects the best healthy replica.
func (e *Engine) Failover(
	ctx context.Context,
	storeKey string,
	targetNode int,
	force bool,
	reason, actor string,
) (directory.DAGFailoverEvent, error) {
	if e == nil || e.Dir == nil {
		return directory.DAGFailoverEvent{}, errors.New("replication: engine unavailable")
	}
	cfg, err := e.Dir.GetClusterHASettings()
	if err != nil {
		return directory.DAGFailoverEvent{}, err
	}
	copies, err := e.Dir.GetDAGCopiesForStore(storeKey)
	if err != nil {
		return directory.DAGFailoverEvent{}, err
	}
	act, target, err := resolveFailoverTarget(e.Dir, copies, targetNode, cfg.MaxFailoverLagSeconds, force)
	if err != nil {
		return directory.DAGFailoverEvent{}, err
	}
	ev, err := e.Dir.PromoteDAGCopy(storeKey, target.NodeID, act.Generation, "failover", reason, actor)
	if err != nil {
		return directory.DAGFailoverEvent{}, err
	}
	e.bestEffortFenceOldActive(ctx, act, ev)
	if e.Router != nil {
		if rErr := e.Router.Refresh(); rErr != nil {
			e.warn("dag.router_refresh.fail", storeKey, target.NodeID, rErr)
		}
	}
	return ev, nil
}

// TryAutoFailover satisfies cluster.FailoverFunc for automatic failover when a pod trips open.
func (e *Engine) TryAutoFailover(ctx context.Context, storeKind, ref, maildir string, deadNodeID int) (int, bool) {
	storeKey := e.canRunAutoFailover(ctx, storeKind, ref, maildir)
	if storeKey == "" {
		return 0, false
	}
	cfg, err := e.Dir.GetClusterHASettings()
	if err != nil || !cfg.AutoFailoverEnabled {
		return 0, false
	}
	copies, err := e.Dir.GetDAGCopiesForStore(storeKey)
	if err != nil {
		return 0, false
	}
	act, best, err := resolveFailoverTarget(e.Dir, copies, -1, cfg.MaxFailoverLagSeconds, false)
	if err != nil || act.NodeID != deadNodeID {
		return 0, false
	}
	ev, pErr := e.Dir.PromoteDAGCopy(storeKey, best.NodeID, act.Generation, "auto_failover", "circuit breaker opened", "system")
	if pErr != nil {
		e.warn("dag.auto_failover.fail", storeKey, best.NodeID, pErr)
		return 0, false
	}
	e.info("dag.auto_failover.ok", ev.StoreKey, best.NodeID)
	return best.NodeID, true
}

func (e *Engine) canRunAutoFailover(ctx context.Context, storeKind, ref, maildir string) string {
	if e == nil || e.Dir == nil || ctx.Err() != nil {
		return ""
	}
	return e.resolveCanonicalStoreKey(storeKind, ref, maildir)
}

func (e *Engine) resolveCanonicalStoreKey(storeKind, ref, maildir string) string {
	norm := strings.ToLower(strings.TrimSpace(ref))
	if norm == "" {
		return ""
	}
	if storeKind == directory.DAGStorePublic {
		return directory.StoreKeyForPublic(norm)
	}
	u, ok, err := e.Dir.GetUser(norm)
	if err == nil && ok {
		if storeKind == directory.DAGStoreArchive || (maildir != "" && u.ArchiveMaildir == maildir) {
			return directory.StoreKeyForArchive(u.Username)
		}
		return directory.StoreKeyForUser(u.Username)
	}
	return directory.StoreKeyForUser(norm)
}

// Reseed forces a full snapshot + missing cid/ sync for targetNode and clears fenced state.
func (e *Engine) Reseed(ctx context.Context, storeKey string, targetNode int, actor string) (uint64, error) {
	if targetNode < 0 || targetNode > 255 {
		return 0, fmt.Errorf("replication: invalid target_node %d", targetNode)
	}
	cn, bytesN, err := e.SyncStoreCopies(ctx, storeKey, targetNode, true)
	if err != nil {
		return 0, err
	}
	e.info(fmt.Sprintf("dag.reseed.ok actor=%s bytes=%d", actor, bytesN), storeKey, targetNode)
	return cn, nil
}

func (e *Engine) bestEffortFenceOldActive(ctx context.Context, oldAct directory.DAGStoreCopy, ev directory.DAGFailoverEvent) {
	if e.Bridge == nil || !e.Router.IsNodeRoutable(oldAct.NodeID) {
		return
	}
	if err := e.Bridge.DAGFence(ctx, oldAct.NodeID, podbridge.DAGFenceReq{
		StoreKey:   oldAct.StoreKey,
		StorePath:  oldAct.Maildir,
		Generation: ev.NewGeneration,
		NewActive:  ev.ToNode,
	}); err != nil {
		e.warn("dag.fence_rpc.warn", oldAct.StoreKey, oldAct.NodeID, err)
	}
}

func findActiveAndTargetCopy(copies []directory.DAGStoreCopy, targetNode int) (act, target directory.DAGStoreCopy, err error) {
	var hasAct, hasTgt bool
	for idx := range copies {
		c := copies[idx]
		if c.Role == directory.DAGRoleActive {
			act = c
			hasAct = true
		}
		if c.NodeID == targetNode {
			target = c
			hasTgt = true
		}
	}
	if !hasAct || !hasTgt {
		return directory.DAGStoreCopy{}, directory.DAGStoreCopy{}, errors.New("replication: active or target DAG copy not found")
	}
	if act.NodeID == targetNode {
		return directory.DAGStoreCopy{}, directory.DAGStoreCopy{}, errors.New("replication: target node is already active")
	}
	return act, target, nil
}

func resolveFailoverTarget(
	dir *directory.SQLDirectory,
	copies []directory.DAGStoreCopy,
	targetNode, maxLagSec int,
	force bool,
) (directory.DAGStoreCopy, directory.DAGStoreCopy, error) {
	act, hasAct := findActiveDAGCopy(copies)
	if !hasAct {
		return directory.DAGStoreCopy{}, directory.DAGStoreCopy{}, errors.New("replication: active DAG copy not found")
	}
	if targetNode >= 0 {
		return resolveSpecificFailoverCopy(copies, targetNode, maxLagSec, force)
	}
	best, found, err := dir.FindBestFailoverCopy(act.StoreKey, act.NodeID, maxLagSec)
	if err != nil {
		return directory.DAGStoreCopy{}, directory.DAGStoreCopy{}, err
	}
	if !found {
		return directory.DAGStoreCopy{}, directory.DAGStoreCopy{}, errors.New("replication: no eligible healthy passive DAG copy within lag limit")
	}
	return act, best, nil
}

func findActiveDAGCopy(copies []directory.DAGStoreCopy) (directory.DAGStoreCopy, bool) {
	for idx := range copies {
		if copies[idx].Role == directory.DAGRoleActive {
			return copies[idx], true
		}
	}
	return directory.DAGStoreCopy{}, false
}

func resolveSpecificFailoverCopy(copies []directory.DAGStoreCopy, targetNode, maxLagSec int, force bool) (directory.DAGStoreCopy, directory.DAGStoreCopy, error) {
	actFound, target, err := findActiveAndTargetCopy(copies, targetNode)
	if err != nil {
		return directory.DAGStoreCopy{}, directory.DAGStoreCopy{}, err
	}
	if !force && target.LagSeconds > maxLagSec {
		return directory.DAGStoreCopy{}, directory.DAGStoreCopy{}, fmt.Errorf("replication: passive lag %ds exceeds max_failover_lag_seconds %ds", target.LagSeconds, maxLagSec)
	}
	return actFound, target, nil
}
