package replication

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"hermex/internal/atomicfile"
	"hermex/internal/directory"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
)

// SyncLocalActiveStores pushes incremental updates for every active store copy
// homed on e.NodeID to its passive DAG replicas.
func (e *Engine) SyncLocalActiveStores(ctx context.Context) error {
	if e == nil || e.Dir == nil || e.Bridge == nil {
		return nil
	}
	node := e.NodeID
	actives, err := e.Dir.ListDAGCopies(directory.DAGCopyFilter{NodeID: &node, Role: directory.DAGRoleActive})
	if err != nil {
		return err
	}
	var errs []error
	for idx := range actives {
		act := actives[idx]
		if ctx.Err() != nil {
			return ctx.Err()
		}
		cn, bytesN, sErr := e.SyncStoreCopies(ctx, act.StoreKey, -1, false)
		if sErr != nil {
			errs = append(errs, sErr)
			continue
		}
		if cn > 0 || bytesN > 0 {
			e.info("dag.sync.ok", act.StoreKey, act.NodeID)
		}
	}
	return errors.Join(errs...)
}

// SyncLocalStoreHook satisfies podbridge.HandlerConfig.DAGSyncHook to let remote
// coordinators pull a final incremental sync before switchover.
func (e *Engine) SyncLocalStoreHook(ctx context.Context, storeKey string, targetNode int, forceSeed bool) (uint64, uint64, error) {
	return e.SyncStoreCopies(ctx, storeKey, targetNode, forceSeed)
}

// SyncStoreCopies replicates storeKey from its local active store to either one
// passive node (targetNode >= 0) or all passive copies (targetNode < 0).
func (e *Engine) SyncStoreCopies(ctx context.Context, storeKey string, targetNode int, forceSeed bool) (uint64, uint64, error) {
	if !e.tryAcquireStoreSlot(storeKey) {
		return 0, 0, fmt.Errorf("replication: sync already in progress for %s", storeKey)
	}
	defer e.releaseStoreSlot(storeKey)

	copies, err := e.Dir.GetDAGCopiesForStore(storeKey)
	if err != nil {
		return 0, 0, err
	}
	act, passives, err := splitActiveAndPassives(copies, targetNode)
	if err != nil {
		return 0, 0, err
	}
	if act.NodeID != e.NodeID {
		return e.forwardPullToActive(ctx, act.NodeID, storeKey, targetNode, forceSeed)
	}
	return e.pushLocalStoreToPassives(ctx, act, passives, forceSeed)
}

func (e *Engine) forwardPullToActive(ctx context.Context, activeNode int, storeKey string, targetNode int, forceSeed bool) (uint64, uint64, error) {
	if e.Bridge == nil {
		return 0, 0, errors.New("replication: bridge unavailable for remote DAG pull")
	}
	resp, err := e.Bridge.DAGPull(ctx, activeNode, podbridge.DAGPullReq{
		StoreKey:   storeKey,
		TargetNode: targetNode,
		ForceSeed:  forceSeed,
	})
	return resp.SyncedCN, resp.BytesTransferred, err
}

func splitActiveAndPassives(copies []directory.DAGStoreCopy, targetNode int) (directory.DAGStoreCopy, []directory.DAGStoreCopy, error) {
	var act directory.DAGStoreCopy
	var foundActive bool
	var passives []directory.DAGStoreCopy
	for idx := range copies {
		c := copies[idx]
		if c.Role == directory.DAGRoleActive {
			act = c
			foundActive = true
			continue
		}
		if targetNode < 0 || c.NodeID == targetNode {
			passives = append(passives, c)
		}
	}
	if !foundActive {
		return directory.DAGStoreCopy{}, nil, errors.New("replication: no active DAG copy found")
	}
	return act, passives, nil
}

func (e *Engine) pushLocalStoreToPassives(
	ctx context.Context,
	act directory.DAGStoreCopy,
	passives []directory.DAGStoreCopy,
	forceSeed bool,
) (uint64, uint64, error) {
	localDir := e.localMaildir(act.Maildir)
	st, err := openExistingForKind(act.StoreKind, localDir)
	if errors.Is(err, objectstore.ErrNotProvisioned) {
		return 0, 0, nil
	}
	if err != nil {
		return 0, 0, err
	}
	wm, err := st.ReplicationWatermark()
	if err != nil {
		closeStoreWarn(e, st, act.StoreKey)
		return 0, 0, err
	}
	srcCIDs, cErr := st.ListCIDFiles()
	if cErr != nil {
		closeStoreWarn(e, st, act.StoreKey)
		return 0, 0, cErr
	}
	act.ActiveCN = wm.MaxCN
	act.LastSyncedCN = wm.MaxCN
	act.LastSyncedAt = time.Now().Unix()
	act.CIDCount = wm.CIDCount
	act.CopyStatus = directory.DAGCopyHealthy
	if uErr := e.Dir.UpsertDAGCopy(act); uErr != nil {
		closeStoreWarn(e, st, act.StoreKey)
		return 0, 0, uErr
	}

	var totalBytes uint64
	var errs []error
	for idx := range passives {
		pCopy := passives[idx]
		needSeed := forceSeed || pCopy.CopyStatus == directory.DAGCopyFenced
		bytesSent, sErr := e.syncOnePassive(ctx, st, localDir, act, srcCIDs, wm, pCopy, needSeed)
		totalBytes += bytesSent
		if sErr != nil {
			errs = append(errs, sErr)
		}
	}
	closeStoreWarn(e, st, act.StoreKey)
	return wm.MaxCN, totalBytes, errors.Join(errs...)
}

func (e *Engine) syncOnePassive(
	ctx context.Context,
	st *objectstore.Store,
	localDir string,
	act directory.DAGStoreCopy,
	srcCIDs map[string]int64,
	srcWM objectstore.ReplicationWatermark,
	pCopy directory.DAGStoreCopy,
	forceSeed bool,
) (uint64, error) {
	if pCopy.NodeID == e.NodeID {
		return 0, nil
	}
	man, err := e.Bridge.DAGManifest(ctx, pCopy.NodeID, act.StoreKey, act.Maildir)
	if err != nil {
		e.markPassiveFailure(pCopy, srcWM.MaxCN, err)
		return 0, err
	}
	if man.Exists && !forceSeed && man.Watermark.Digest == srcWM.Digest {
		return e.markPassiveUpToDate(pCopy, srcWM), nil
	}
	missing := missingCIDSet(srcCIDs, man.CIDFiles, forceSeed || !man.Exists)
	bytesSent, sErr := e.stageAndStreamDelta(ctx, st, localDir, act, srcWM, pCopy, missing)
	if sErr != nil {
		e.markPassiveFailure(pCopy, srcWM.MaxCN, sErr)
		return bytesSent, sErr
	}
	return bytesSent, nil
}

func (e *Engine) markPassiveUpToDate(pCopy directory.DAGStoreCopy, srcWM objectstore.ReplicationWatermark) uint64 {
	pCopy.CopyStatus = directory.DAGCopyHealthy
	pCopy.ActiveCN = srcWM.MaxCN
	pCopy.LastSyncedCN = srcWM.MaxCN
	pCopy.LastSyncedAt = time.Now().Unix()
	pCopy.LagSeconds = 0
	pCopy.CIDCount = srcWM.CIDCount
	pCopy.LastError = ""
	if err := e.Dir.UpsertDAGCopy(pCopy); err != nil {
		e.warn("dag.copy_update.fail", pCopy.StoreKey, pCopy.NodeID, err)
	}
	return 0
}

func (e *Engine) markPassiveFailure(pCopy directory.DAGStoreCopy, activeCN uint64, err error) {
	now := time.Now().Unix()
	pCopy.CopyStatus = directory.DAGCopyFailed
	pCopy.ActiveCN = activeCN
	if pCopy.LastSyncedAt > 0 {
		pCopy.LagSeconds = max(0, int(now-pCopy.LastSyncedAt))
	}
	pCopy.LastError = err.Error()
	if uErr := e.Dir.UpsertDAGCopy(pCopy); uErr != nil {
		e.warn("dag.copy_err_update.fail", pCopy.StoreKey, pCopy.NodeID, uErr)
	}
}

func (e *Engine) stageAndStreamDelta(
	ctx context.Context,
	st *objectstore.Store,
	localDir string,
	act directory.DAGStoreCopy,
	srcWM objectstore.ReplicationWatermark,
	pCopy directory.DAGStoreCopy,
	missing []string,
) (uint64, error) {
	stageDir, err := os.MkdirTemp("", "hermex-dag-src-*")
	if err != nil {
		return 0, err
	}
	defer removeTempWarn(e, stageDir)

	if err := st.SnapshotDBsOnly(stageDir); err != nil {
		return 0, err
	}
	stagedBytes, err := copyMissingCIDsToStage(localDir, stageDir, missing)
	if err != nil {
		return 0, err
	}
	dbBytes := fileSizes(filepath.Join(stageDir, "objects.sqlite3"), filepath.Join(stageDir, "imapindex.sqlite3"))
	totalBytes := stagedBytes + dbBytes

	resp, err := streamStageTar(ctx, e.Bridge, pCopy.NodeID, act.StoreKey, act.Maildir, stageDir)
	if err != nil {
		return totalBytes, err
	}
	now := time.Now().Unix()
	pCopy.CopyStatus = directory.DAGCopyHealthy
	pCopy.ActiveCN = srcWM.MaxCN
	pCopy.LastSyncedCN = resp.Watermark.MaxCN
	pCopy.LastSyncedAt = now
	pCopy.LagSeconds = 0
	pCopy.CIDCount = resp.Watermark.CIDCount
	pCopy.BytesTransferred += totalBytes
	pCopy.LastError = ""
	if uErr := e.Dir.UpsertDAGCopy(pCopy); uErr != nil {
		return totalBytes, uErr
	}
	return totalBytes, nil
}

func streamStageTar(
	ctx context.Context,
	bridge *podbridge.Client,
	targetNode int,
	storeKey, maildir, stageDir string,
) (podbridge.DAGSyncResp, error) {
	pr, pw := io.Pipe()
	errCh := make(chan error, 1)
	go func() {
		sErr := podbridge.StreamDirTarGz(stageDir, pw)
		if cErr := pw.CloseWithError(sErr); cErr != nil && sErr == nil {
			sErr = cErr
		}
		errCh <- sErr
	}()
	resp, syncErr := bridge.DAGSyncStream(ctx, targetNode, storeKey, maildir, pr)
	if cErr := pr.Close(); cErr != nil && syncErr == nil {
		syncErr = cErr
	}
	streamErr := <-errCh
	return resp, errors.Join(syncErr, streamErr)
}

func missingCIDSet(src, dst map[string]int64, full bool) []string {
	var out []string
	for rel, sz := range src {
		if full {
			out = append(out, rel)
			continue
		}
		if dSz, ok := dst[rel]; !ok || dSz != sz {
			out = append(out, rel)
		}
	}
	return out
}

func copyMissingCIDsToStage(maildir, stageDir string, missing []string) (uint64, error) {
	var total uint64
	for idx := range missing {
		rel := missing[idx]
		src := filepath.Join(maildir, "cid", filepath.FromSlash(rel))
		dst := filepath.Join(stageDir, "cid", filepath.FromSlash(rel))
		n, err := copyStageFile(src, dst)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

func copyStageFile(src, dst string) (uint64, error) {
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return 0, err
	}
	// #nosec G304 -- src is an internal replication staging path under the local store root
	in, err := os.Open(src)
	if err != nil {
		return 0, err
	}
	defer closeReaderSilent(in)
	var copied int64
	if err := atomicfile.WriteFunc(dst, 0o600, func(w io.Writer) error {
		n, wErr := io.Copy(w, in)
		copied = n
		return wErr
	}); err != nil {
		return 0, err
	}
	if copied < 0 {
		return 0, nil
	}
	return uint64(copied), nil
}

func closeReaderSilent(c io.Closer) {
	if err := c.Close(); err != nil {
		return
	}
}

func openExistingForKind(kind, dir string) (*objectstore.Store, error) {
	if kind == directory.DAGStorePublic {
		return objectstore.OpenPublicExisting(dir)
	}
	return objectstore.OpenExisting(dir)
}

func closeStoreWarn(e *Engine, c io.Closer, key string) {
	if err := c.Close(); err != nil {
		e.warn("dag.store_close.fail", key, e.NodeID, err)
	}
}

func removeTempWarn(e *Engine, dir string) {
	if err := os.RemoveAll(dir); err != nil {
		e.warn("dag.temp_cleanup.fail", dir, e.NodeID, err)
	}
}

func fileSizes(paths ...string) uint64 {
	var total uint64
	for idx := range paths {
		p := paths[idx]
		if st, err := os.Stat(p); err == nil && st.Size() > 0 {
			// #nosec G115 -- st.Size() > 0 checked immediately above
			total += uint64(st.Size())
		}
	}
	return total
}
