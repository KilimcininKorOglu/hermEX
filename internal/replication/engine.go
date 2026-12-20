package replication

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"hermex/internal/cluster"
	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/podbridge"
)

const (
	defaultSyncInterval = 30 * time.Second
	reconcileTimeout    = 30 * time.Second
)

// Engine orchestrates application-level DAG replication, switchover, failover,
// auto-failover, and passive copy reconciliation across backend pods.
type Engine struct {
	Dir              *directory.SQLDirectory
	Router           *cluster.Router
	Bridge           *podbridge.Client
	Paths            podbridge.PathRoots
	NodeID           int
	Logger           *logging.Logger
	StorePathRewrite func(string) string

	mu       sync.Mutex
	inFlight map[string]bool
}

// NewEngine constructs a DAG replication engine for localNodeID.
func NewEngine(
	dir *directory.SQLDirectory,
	router *cluster.Router,
	bridge *podbridge.Client,
	paths podbridge.PathRoots,
	nodeID int,
	logger *logging.Logger,
) *Engine {
	return &Engine{
		Dir:      dir,
		Router:   router,
		Bridge:   bridge,
		Paths:    paths,
		NodeID:   nodeID,
		Logger:   logger,
		inFlight: make(map[string]bool),
	}
}

// Run executes periodic copy reconciliation and continuous replication for local stores.
func (e *Engine) Run(ctx context.Context) {
	if e == nil || e.Dir == nil || e.Bridge == nil {
		return
	}
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	var lastRun time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			interval := e.effectiveMinInterval()
			if !lastRun.IsZero() && now.Sub(lastRun) < interval {
				continue
			}
			lastRun = now
			e.runGuardedPass(ctx)
		}
	}
}

func (e *Engine) effectiveMinInterval() time.Duration {
	policies, err := e.Dir.ListDAGPolicies()
	if err != nil {
		return defaultSyncInterval
	}
	best := 0
	for idx := range policies {
		p := policies[idx]
		if !p.Enabled {
			continue
		}
		if best == 0 || p.SyncIntervalSeconds < best {
			best = p.SyncIntervalSeconds
		}
	}
	if best <= 0 {
		return defaultSyncInterval
	}
	return time.Duration(best) * time.Second
}

func (e *Engine) runGuardedPass(ctx context.Context) {
	if e.Router != nil && e.Router.IsLocalMaintenance() {
		return
	}
	pCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	lockName := directory.NodeLockName(directory.LockDAGReplication, e.NodeID)
	release, ok, err := e.Dir.TryLock(pCtx, lockName)
	if err != nil || !ok {
		return
	}
	defer release()
	if rErr := e.ReconcileCopies(pCtx); rErr != nil {
		e.warn("dag.reconcile.fail", "", e.NodeID, rErr)
	}
	if sErr := e.SyncLocalActiveStores(pCtx); sErr != nil {
		e.warn("dag.sync_cycle.fail", "", e.NodeID, sErr)
	}
}

// ReconcileCopies ensures active and passive dag_store_copies rows match enabled
// DAG policies across primary mailboxes, online archives, and public folders.
func (e *Engine) ReconcileCopies(ctx context.Context) error {
	if e == nil || e.Dir == nil || ctx.Err() != nil {
		return ctx.Err()
	}
	policies, err := e.Dir.ListDAGPolicies()
	if err != nil {
		return err
	}
	servers, err := e.Dir.ListServers()
	if err != nil {
		return err
	}
	domains, err := e.Dir.ListDomains()
	if err != nil {
		return err
	}
	users, err := e.Dir.ListDAGReplicationUserTargets()
	if err != nil {
		return err
	}
	policyIdx := indexEnabledPolicies(policies)
	return e.reconcileTargets(policyIdx, servers, domains, users)
}

type policyIndex struct {
	global   *directory.DAGPolicy
	byDomain map[int64]directory.DAGPolicy
}

func (p policyIndex) forDomain(domainID int64) (directory.DAGPolicy, bool) {
	if pol, ok := p.byDomain[domainID]; ok {
		return pol, true
	}
	if p.global != nil {
		return *p.global, true
	}
	return directory.DAGPolicy{}, false
}

func indexEnabledPolicies(list []directory.DAGPolicy) policyIndex {
	idx := policyIndex{byDomain: make(map[int64]directory.DAGPolicy)}
	for i := range list {
		pol := list[i]
		if !pol.Enabled {
			continue
		}
		if pol.ScopeType == directory.RuleScopeGlobal && idx.global == nil {
			cp := pol
			idx.global = &cp
		} else if pol.ScopeType == directory.RuleScopeDomain {
			idx.byDomain[pol.DomainID] = pol
		}
	}
	return idx
}

func (e *Engine) reconcileTargets(
	idx policyIndex,
	servers []directory.Server,
	domains []directory.DomainInfo,
	users []directory.DAGReplicationUserTarget,
) error {
	expected := make(map[string]bool)
	if err := e.reconcileUserTargets(idx, servers, users, expected); err != nil {
		return err
	}
	if err := e.reconcilePublicTargets(idx, servers, domains, expected); err != nil {
		return err
	}
	return e.pruneStaleCopies(expected)
}

func (e *Engine) reconcileUserTargets(
	idx policyIndex,
	servers []directory.Server,
	users []directory.DAGReplicationUserTarget,
	expected map[string]bool,
) error {
	for uIdx := range users {
		u := users[uIdx]
		pol, ok := idx.forDomain(u.DomainID)
		if !ok {
			continue
		}
		if pol.IncludePrimary {
			k := directory.StoreKeyForUser(u.Username)
			if err := e.ensureCopySet(k, directory.DAGStorePrimary, u.Username, u.Maildir, u.Homeserver, pol, servers, expected); err != nil {
				return err
			}
		}
		if pol.IncludeArchive && u.ArchiveMaildir != "" {
			k := directory.StoreKeyForArchive(u.Username)
			if err := e.ensureCopySet(k, directory.DAGStoreArchive, u.Username, u.ArchiveMaildir, u.Homeserver, pol, servers, expected); err != nil {
				return err
			}
		}
	}
	return nil
}

func (e *Engine) reconcilePublicTargets(
	idx policyIndex,
	servers []directory.Server,
	domains []directory.DomainInfo,
	expected map[string]bool,
) error {
	if e.Paths == nil {
		return nil
	}
	for dIdx := range domains {
		dom := domains[dIdx]
		pol, ok := idx.forDomain(dom.ID)
		if !ok || !pol.IncludePublicFolders {
			continue
		}
		pubDir := e.Paths.HomedirFor(dom.Name)
		if pubDir == "" {
			continue
		}
		if dom.Homeserver == e.NodeID {
			info, statErr := os.Stat(filepath.Join(pubDir, "objects.sqlite3"))
			if errors.Is(statErr, os.ErrNotExist) || info == nil {
				continue
			}
		}
		k := directory.StoreKeyForPublic(dom.Name)
		if err := e.ensureCopySet(k, directory.DAGStorePublic, dom.Name, pubDir, dom.Homeserver, pol, servers, expected); err != nil {
			return err
		}
	}
	return nil
}

func (e *Engine) pruneStaleCopies(expected map[string]bool) error {
	all, err := e.Dir.ListDAGCopies(directory.DAGCopyFilter{})
	if err != nil {
		return err
	}
	for idx := range all {
		c := all[idx]
		if expected[copyIDKey(c.StoreKey, c.NodeID)] {
			continue
		}
		if del, dErr := e.Dir.DeleteDAGCopy(c.StoreKey, c.NodeID); dErr != nil {
			return dErr
		} else if del {
			e.info("dag.copy_pruned", c.StoreKey, c.NodeID)
		}
	}
	return nil
}

func copyIDKey(storeKey string, nodeID int) string {
	return fmt.Sprintf("%s#%d", storeKey, nodeID)
}

func (e *Engine) ensureCopySet(
	storeKey, kind, ownerRef, maildir string,
	activeNode int,
	pol directory.DAGPolicy,
	servers []directory.Server,
	expected map[string]bool,
) error {
	existing, err := e.Dir.GetDAGCopiesForStore(storeKey)
	if err != nil {
		return err
	}
	existingMap := make(map[int]directory.DAGStoreCopy, len(existing))
	gen := uint64(1)
	for idx := range existing {
		c := existing[idx]
		existingMap[c.NodeID] = c
		if c.Generation > gen {
			gen = c.Generation
		}
	}
	activeCopy := existingMap[activeNode]
	activeCopy.StoreKey = storeKey
	activeCopy.NodeID = activeNode
	activeCopy.StoreKind = kind
	activeCopy.OwnerRef = ownerRef
	activeCopy.Maildir = maildir
	activeCopy.Role = directory.DAGRoleActive
	activeCopy.CopyStatus = directory.DAGCopyHealthy
	activeCopy.Generation = gen
	if err := e.Dir.UpsertDAGCopy(activeCopy); err != nil {
		return err
	}
	expected[copyIDKey(storeKey, activeNode)] = true
	passives := selectPassiveNodes(activeNode, pol, servers)
	for idx := range passives {
		pid := passives[idx]
		pCopy := existingMap[pid]
		pCopy.StoreKey = storeKey
		pCopy.NodeID = pid
		pCopy.StoreKind = kind
		pCopy.OwnerRef = ownerRef
		pCopy.Maildir = maildir
		pCopy.Role = directory.DAGRolePassive
		if pCopy.CopyStatus == "" {
			pCopy.CopyStatus = directory.DAGCopySeeding
		}
		pCopy.Generation = gen
		if err := e.Dir.UpsertDAGCopy(pCopy); err != nil {
			return err
		}
		expected[copyIDKey(storeKey, pid)] = true
	}
	return nil
}

func selectPassiveNodes(activeNode int, pol directory.DAGPolicy, servers []directory.Server) []int {
	needed := max(0, pol.CopyCount-1)
	if needed == 0 {
		return nil
	}
	candidates := pol.TargetNodes
	if len(candidates) == 0 {
		candidates = enabledServerIDs(servers)
	}
	enabled := make(map[int]bool, len(servers))
	for idx := range servers {
		if servers[idx].Enabled && directory.NormalizePodDrainState(servers[idx].DrainState) == directory.PodDrainStateActive {
			enabled[servers[idx].ID] = true
		}
	}
	var out []int
	seen := map[int]bool{activeNode: true}
	for idx := range candidates {
		id := candidates[idx]
		if seen[id] || !enabled[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
		if len(out) >= needed {
			break
		}
	}
	sort.Ints(out)
	return out
}

func enabledServerIDs(servers []directory.Server) []int {
	var out []int
	for idx := range servers {
		if servers[idx].Enabled {
			out = append(out, servers[idx].ID)
		}
	}
	sort.Ints(out)
	return out
}

func (e *Engine) localMaildir(maildir string) string {
	if e != nil && e.StorePathRewrite != nil {
		return e.StorePathRewrite(maildir)
	}
	return maildir
}

func (e *Engine) tryAcquireStoreSlot(storeKey string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.inFlight[storeKey] {
		return false
	}
	e.inFlight[storeKey] = true
	return true
}

func (e *Engine) releaseStoreSlot(storeKey string) {
	e.mu.Lock()
	delete(e.inFlight, storeKey)
	e.mu.Unlock()
}

func (e *Engine) warn(name, ref string, nodeID int, err error) {
	if e == nil || e.Logger == nil || err == nil {
		return
	}
	e.Logger.Emit(logging.Event{
		Level: logging.LevelWarn, Subsystem: logging.Store, Name: name, User: ref,
		Fields: logging.Fields{"node_id": nodeID}, Err: err.Error(),
	})
}

func (e *Engine) info(name, ref string, nodeID int) {
	if e == nil || e.Logger == nil {
		return
	}
	e.Logger.Emit(logging.Event{
		Level: logging.LevelInfo, Subsystem: logging.Store, Name: name, User: ref,
		Fields: logging.Fields{"node_id": nodeID},
	})
}
