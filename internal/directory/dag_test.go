package directory

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestDAGPolicyCopiesPromotionAndFencing(t *testing.T) {
	d, db := freshDirectory(t)
	defer cleanTables(t, db)
	root := t.TempDir()

	seedServersForDAGTest(t, d)
	domID, err := d.CreateDomain("dag.test", filepath.Join(root, "dom"))
	mustNoErr(t, "create domain", err)
	seedUser(t, d, root, "alice@dag.test", "StrongPass!123")

	if err := ValidateDAGPolicy(DAGPolicy{Name: "bad", ScopeType: "bad"}); err == nil {
		t.Fatal("expected error for invalid scope")
	}
	polID, err := d.UpsertDAGPolicy(DAGPolicy{
		Name: "GlobalHA", ScopeType: RuleScopeGlobal, Enabled: true,
		TargetNodes: []int{0, 1}, CopyCount: 2, SyncIntervalSeconds: 30,
		IncludePrimary: true, IncludeArchive: true, IncludePublicFolders: true,
	})
	mustNoErr(t, "upsert global policy", err)
	if polID <= 0 {
		t.Fatalf("expected positive policy id, got %d", polID)
	}
	pols, err := d.ListDAGPolicies()
	mustNoErr(t, "list policies", err)
	wantEq(t, "policies len", len(pols), 1)
	wantEq(t, "domain id", domID > 0, true)

	storeKey := StoreKeyForUser("alice@dag.test")
	archKey := StoreKeyForArchive("alice@dag.test")
	seedDAGCopiesForAlice(t, d, storeKey, archKey, root)

	// Node 1 has a copy -> DeleteServer(1) must be blocked.
	if deleted, dErr := d.DeleteServer(1); deleted || !errors.Is(dErr, ErrServerInUse) {
		t.Fatalf("expected ErrServerInUse deleting server 1 with DAG copy, got (%v, %v)", deleted, dErr)
	}

	best, ok, err := d.FindBestFailoverCopy(storeKey, 0, 60)
	mustNoErr(t, "find best copy", err)
	wantEq(t, "best copy found", ok, true)
	wantEq(t, "best copy node", best.NodeID, 1)

	// Stale expected generation rejected.
	if _, pErr := d.PromoteDAGCopy(storeKey, 1, 99, "failover", "stale", "admin"); !errors.Is(pErr, ErrDAGGenerationConflict) {
		t.Fatalf("expected ErrDAGGenerationConflict, got %v", pErr)
	}

	// Valid failover promotion succeeds, increments generation, and moves user homeserver.
	ev, err := d.PromoteDAGCopy(storeKey, 1, 1, "failover", "pod 0 down", "system")
	mustNoErr(t, "promote dag copy", err)
	wantEq(t, "new generation", ev.NewGeneration, uint64(2))
	wantEq(t, "to node", ev.ToNode, 1)

	_, hs, found := d.ResolveRoute("alice@dag.test")
	wantEq(t, "route found", found, true)
	wantEq(t, "alice moved to node 1", hs, 1)

	copies, err := d.GetDAGCopiesForStore(storeKey)
	mustNoErr(t, "get copies", err)
	assertPromotedAndFenced(t, copies)

	archCopies, err := d.GetDAGCopiesForStore(archKey)
	mustNoErr(t, "get companion archive copies", err)
	assertPromotedAndFenced(t, archCopies)

	events, err := d.ListDAGFailoverEvents(storeKey, 10)
	mustNoErr(t, "list failover events", err)
	wantEq(t, "events len", len(events), 1)
}

func seedServersForDAGTest(t *testing.T, d *SQLDirectory) {
	t.Helper()
	mustNoErr(t, "server 0", d.UpsertServer(Server{ID: 0, Name: "pod0", Hostname: "p0.local", Enabled: true, IsDefault: true, Weight: 100}))
	mustNoErr(t, "server 1", d.UpsertServer(Server{ID: 1, Name: "pod1", Hostname: "p1.local", Enabled: true, Weight: 100}))
}

func seedDAGCopiesForAlice(t *testing.T, d *SQLDirectory, storeKey, archKey, root string) {
	t.Helper()
	mustNoErr(t, "primary active", d.UpsertDAGCopy(DAGStoreCopy{
		StoreKey: storeKey, NodeID: 0, StoreKind: DAGStorePrimary, OwnerRef: "alice@dag.test",
		Maildir: filepath.Join(root, "alice"), Role: DAGRoleActive, CopyStatus: DAGCopyHealthy, Generation: 1, ActiveCN: 42, LastSyncedCN: 42, LastSyncedAt: 100,
	}))
	mustNoErr(t, "primary passive", d.UpsertDAGCopy(DAGStoreCopy{
		StoreKey: storeKey, NodeID: 1, StoreKind: DAGStorePrimary, OwnerRef: "alice@dag.test",
		Maildir: filepath.Join(root, "alice"), Role: DAGRolePassive, CopyStatus: DAGCopyHealthy, Generation: 1, ActiveCN: 42, LastSyncedCN: 41, LastSyncedAt: 100, LagSeconds: 5,
	}))
	mustNoErr(t, "archive active", d.UpsertDAGCopy(DAGStoreCopy{
		StoreKey: archKey, NodeID: 0, StoreKind: DAGStoreArchive, OwnerRef: "alice@dag.test",
		Maildir: filepath.Join(root, "alice-arch"), Role: DAGRoleActive, CopyStatus: DAGCopyHealthy, Generation: 1,
	}))
	mustNoErr(t, "archive passive", d.UpsertDAGCopy(DAGStoreCopy{
		StoreKey: archKey, NodeID: 1, StoreKind: DAGStoreArchive, OwnerRef: "alice@dag.test",
		Maildir: filepath.Join(root, "alice-arch"), Role: DAGRolePassive, CopyStatus: DAGCopyHealthy, Generation: 1, LastSyncedAt: 100,
	}))
}

func assertPromotedAndFenced(t *testing.T, copies []DAGStoreCopy) {
	t.Helper()
	wantEq(t, "copies count", len(copies), 2)
	for _, c := range copies {
		if c.NodeID == 0 {
			wantEq(t, "old active fenced", c.CopyStatus, DAGCopyFenced)
			wantEq(t, "old active role", c.Role, DAGRolePassive)
		}
		if c.NodeID == 1 {
			wantEq(t, "new active role", c.Role, DAGRoleActive)
			wantEq(t, "new active gen", c.Generation, uint64(2))
		}
	}
}
