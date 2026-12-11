package replication

import (
	"context"
	"database/sql"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"

	"hermex/internal/cluster"
	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
)

type testReplRoots struct{ root string }

func (r testReplRoots) MailboxRoots() []string { return []string{r.root} }
func (r testReplRoots) HomedirFor(domain string) string {
	return filepath.Join(r.root, "domain", domain)
}

func openReplTestDB(t *testing.T) (*directory.SQLDirectory, *sql.DB) {
	t.Helper()
	dsn := os.Getenv("HERMEX_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("HERMEX_TEST_MYSQL_DSN not set; skipping MariaDB replication test")
	}
	cfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatalf("parse dsn: %v", err)
	}
	dbName := cfg.DBName + "_repl"
	cfg.DBName = ""
	boot, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	if res, execErr := boot.Exec("CREATE DATABASE IF NOT EXISTS `" + dbName + "`"); execErr != nil || res == nil {
		t.Fatalf("create db %s: err=%v res=%v", dbName, execErr, res)
	}
	if cErr := boot.Close(); cErr != nil {
		t.Fatalf("close boot db: %v", cErr)
	}
	cfg.DBName = dbName
	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	dir := directory.NewSQL(db)
	if err := dir.EnsureSchema(); err != nil {
		t.Fatalf("ensure schema: %v", err)
	}
	cleanupReplTables(t, db)
	t.Cleanup(func() {
		cleanupReplTables(t, db)
		if cErr := db.Close(); cErr != nil {
			t.Logf("close repl db: %v", cErr)
		}
	})
	return dir, db
}

func cleanupReplTables(t *testing.T, db *sql.DB) {
	t.Helper()
	tables := []string{
		"dag_failover_events", "dag_store_copies", "dag_replication_policies",
		"cluster_node_health", "cluster_ha_settings", "mailbox_move_locks",
		"webmail_sessions", "users", "domains", "servers",
	}
	for idx := range tables {
		if res, err := db.Exec("DELETE FROM " + tables[idx]); err != nil || res == nil {
			t.Fatalf("clean %s: err=%v res=%v", tables[idx], err, res)
		}
	}
}

type replTestEnv struct {
	dir       *directory.SQLDirectory
	sharedDir string
	pod0Root  string
	pod1Root  string
	eng0      *Engine
	eng1      *Engine
	router0   *cluster.Router
	router1   *cluster.Router
	ts0       *httptest.Server
	ts1       *httptest.Server
}

func makePathRewrite(logicalRoot, physRoot string) func(string) string {
	return func(p string) string {
		rel, err := filepath.Rel(logicalRoot, p)
		if err != nil {
			return p
		}
		return filepath.Join(physRoot, rel)
	}
}

func setupTwoPodReplEnv(t *testing.T) *replTestEnv {
	t.Helper()
	dir, db := openReplTestDB(t)
	if db == nil {
		t.Fatal("nil db")
	}
	sharedDir := t.TempDir()
	pod0Root := t.TempDir()
	pod1Root := t.TempDir()
	roots := testReplRoots{root: sharedDir}
	secret := []byte("repl-test-podbridge-secret-32b!!")
	rw0 := makePathRewrite(sharedDir, pod0Root)
	rw1 := makePathRewrite(sharedDir, pod1Root)

	var eng0, eng1 *Engine
	h0 := podbridge.NewHandler(podbridge.HandlerConfig{
		Accounts: dir, Dir: dir, Paths: roots, Secret: secret, NodeID: 0,
		StorePathRewrite: rw0,
		DAGSyncHook: func(ctx context.Context, key string, target int, force bool) (uint64, uint64, error) {
			return eng0.SyncStoreCopies(ctx, key, target, force)
		},
	})
	h1 := podbridge.NewHandler(podbridge.HandlerConfig{
		Accounts: dir, Dir: dir, Paths: roots, Secret: secret, NodeID: 1,
		StorePathRewrite: rw1,
		DAGSyncHook: func(ctx context.Context, key string, target int, force bool) (uint64, uint64, error) {
			return eng1.SyncStoreCopies(ctx, key, target, force)
		},
	})
	ts0 := httptest.NewTLSServer(h0)
	ts1 := httptest.NewTLSServer(h1)
	t.Cleanup(ts0.Close)
	t.Cleanup(ts1.Close)

	mustNoErrRepl(t, "srv0", dir.UpsertServer(directory.Server{ID: 0, Name: "pod0", Hostname: "p0.local", InternalHTTPURL: ts0.URL, Enabled: true, IsDefault: true, Weight: 100}))
	mustNoErrRepl(t, "srv1", dir.UpsertServer(directory.Server{ID: 1, Name: "pod1", Hostname: "p1.local", InternalHTTPURL: ts1.URL, Enabled: true, Weight: 100}))

	r0 := cluster.NewRouter(0, false, dir, dir, nil)
	r1 := cluster.NewRouter(1, false, dir, dir, nil)
	r0.SetHealthProber(secret, dir)
	r1.SetHealthProber(secret, dir)
	b0 := podbridge.NewClient(r0, secret, nil)
	b1 := podbridge.NewClient(r1, secret, nil)

	eng0 = NewEngine(dir, r0, b0, roots, 0, nil)
	eng0.StorePathRewrite = rw0
	eng1 = NewEngine(dir, r1, b1, roots, 1, nil)
	eng1.StorePathRewrite = rw1
	r0.SetFailoverHandler(eng0.TryAutoFailover)
	r1.SetFailoverHandler(eng1.TryAutoFailover)

	return &replTestEnv{
		dir: dir, sharedDir: sharedDir, pod0Root: pod0Root, pod1Root: pod1Root,
		eng0: eng0, eng1: eng1, router0: r0, router1: r1, ts0: ts0, ts1: ts1,
	}
}

func TestDAGContinuousSyncSwitchoverAndAutoFailover(t *testing.T) {
	env := setupTwoPodReplEnv(t)
	ctx := context.Background()
	aliceDir := seedReplTestDomainAndUser(t, env)
	pod0Alice := env.eng0.localMaildir(aliceDir)
	pod1Alice := env.eng1.localMaildir(aliceDir)
	seedInitialReplMailboxMsg(t, pod0Alice)
	enableGlobalReplPolicy(t, env)

	storeKey := directory.StoreKeyForUser("alice@repl.test")
	assertInitialSyncAndSwitchover(t, ctx, env, storeKey, pod1Alice)
	assertPullSyncAutoFailoverAndReseed(t, ctx, env, storeKey, pod1Alice)
}

func seedReplTestDomainAndUser(t *testing.T, env *replTestEnv) string {
	t.Helper()
	domPath := filepath.Join(env.sharedDir, "domain", "repl.test")
	if domID, err := env.dir.CreateDomain("repl.test", domPath); err != nil || domID <= 0 {
		t.Fatalf("create domain: id=%d err=%v", domID, err)
	}
	aliceDir := filepath.Join(env.sharedDir, "users", "alice")
	if uid, err := env.dir.CreateUser("alice@repl.test", "StrongPass!123", aliceDir); err != nil || uid <= 0 {
		t.Fatalf("create user: uid=%d err=%v", uid, err)
	}
	archDir := filepath.Join(env.sharedDir, "users", "alice-arch")
	if archSt, err := env.dir.EnableUserArchive("alice@repl.test", archDir, "Online Archive", nil); err != nil || !archSt.Enabled {
		t.Fatalf("enable archive: st=%+v err=%v", archSt, err)
	}
	return aliceDir
}

func seedInitialReplMailboxMsg(t *testing.T, storePath string) {
	t.Helper()
	st, err := objectstore.Open(storePath)
	mustNoErrRepl(t, "open alice store on pod0", err)
	rawMsg := "From: alice@repl.test\r\nTo: bob@repl.test\r\nSubject: DAGMsg1\r\n\r\n" + strings.Repeat("Q", 65536) + "\r\n"
	if info, aErr := st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte(rawMsg), time.Now(), 0); aErr != nil || info.UID == 0 {
		t.Fatalf("append msg: info=%+v err=%v", info, aErr)
	}
	mustNoErrRepl(t, "close alice store on pod0", st.Close())
}

func enableGlobalReplPolicy(t *testing.T, env *replTestEnv) {
	t.Helper()
	if polID, pErr := env.dir.UpsertDAGPolicy(directory.DAGPolicy{
		Name: "DualPod", ScopeType: directory.RuleScopeGlobal, Enabled: true,
		TargetNodes: []int{0, 1}, CopyCount: 2, SyncIntervalSeconds: 10,
		IncludePrimary: true, IncludeArchive: true, IncludePublicFolders: true,
	}); pErr != nil || polID <= 0 {
		t.Fatalf("upsert dag policy: id=%d err=%v", polID, pErr)
	}
}

func assertInitialSyncAndSwitchover(t *testing.T, ctx context.Context, env *replTestEnv, storeKey, pod1Alice string) {
	t.Helper()
	mustNoErrRepl(t, "reconcile", env.eng0.ReconcileCopies(ctx))
	mustNoErrRepl(t, "sync active", env.eng0.SyncLocalActiveStores(ctx))
	copies, err := env.dir.GetDAGCopiesForStore(storeKey)
	mustNoErrRepl(t, "get copies", err)
	if len(copies) != 2 || copies[1].CopyStatus != directory.DAGCopyHealthy || copies[1].LastSyncedCN == 0 || copies[1].BytesTransferred == 0 {
		t.Fatalf("expected healthy synced passive copy with bytes transferred, got %+v", copies)
	}
	stPod1, err := objectstore.OpenExisting(pod1Alice)
	mustNoErrRepl(t, "open pod1 replica", err)
	msgs1, err := stPod1.ListMessages(int64(mapi.PrivateFIDInbox))
	mustNoErrRepl(t, "list pod1 msgs", err)
	if len(msgs1) != 1 {
		t.Fatalf("expected 1 replicated msg on pod1, got %d", len(msgs1))
	}
	mustNoErrRepl(t, "close pod1 store", stPod1.Close())
	ev, err := env.eng0.Switchover(ctx, storeKey, 1, "tester")
	mustNoErrRepl(t, "switchover 0->1", err)
	dec, ok := env.router0.ResolveUser("alice@repl.test")
	if ev.ToNode != 1 || ev.NewGeneration != 2 || !ok || dec.NodeID != 1 {
		t.Fatalf("switchover verification failed: ev=%+v dec=%+v ok=%v", ev, dec, ok)
	}
}

func assertPullSyncAutoFailoverAndReseed(t *testing.T, ctx context.Context, env *replTestEnv, storeKey, pod1Alice string) {
	t.Helper()
	assertPullSyncOneToZero(t, ctx, env, storeKey, pod1Alice)
	haCfg := directory.DefaultClusterHASettings()
	haCfg.FailureThreshold = 2
	haCfg.AutoFailoverEnabled = true
	mustNoErrRepl(t, "save ha cfg", env.dir.SetClusterHASettings(haCfg))
	mustNoErrRepl(t, "refresh ha settings", env.router0.RefreshHASettings())
	env.router0.RecordNodeFailure(1, "pod 1 power loss")
	env.router0.RecordNodeFailure(1, "pod 1 power loss")
	decFailover, okFail := env.router0.ResolveUser("alice@repl.test")
	if !okFail || !decFailover.FailoverApplied || decFailover.NodeID != 0 {
		t.Fatalf("expected hybrid auto-failover back to pod 0, got (%+v, %v)", decFailover, okFail)
	}
	env.router0.ResetCircuit(1)
	if cnReseed, err := env.eng0.Reseed(ctx, storeKey, 1, "tester"); err != nil || cnReseed == 0 {
		t.Fatalf("reseed pod 1: cn=%d err=%v", cnReseed, err)
	}
}

func assertPullSyncOneToZero(t *testing.T, ctx context.Context, env *replTestEnv, storeKey, pod1Alice string) {
	t.Helper()
	st2, err := objectstore.OpenExisting(pod1Alice)
	mustNoErrRepl(t, "reopen store on pod1", err)
	rawMsg2 := "From: alice@repl.test\r\nTo: bob@repl.test\r\nSubject: DAGMsg2\r\n\r\nhello2\r\n"
	if info2, aErr := st2.AppendMessage(int64(mapi.PrivateFIDInbox), []byte(rawMsg2), time.Now(), 0); aErr != nil || info2.UID == 0 {
		t.Fatalf("append msg 2: info=%+v err=%v", info2, aErr)
	}
	mustNoErrRepl(t, "close store 2", st2.Close())
	if cn, bytesN, sErr := env.eng0.SyncStoreCopies(ctx, storeKey, 0, false); sErr != nil || cn == 0 || bytesN == 0 {
		t.Fatalf("pull sync 1->0: cn=%d bytes=%d err=%v", cn, bytesN, sErr)
	}
}

func mustNoErrRepl(t *testing.T, what string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
}
