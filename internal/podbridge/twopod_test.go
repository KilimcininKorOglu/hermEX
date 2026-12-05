package podbridge_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"

	"hermex/internal/admin"
	"hermex/internal/antispam"
	"hermex/internal/cluster"
	"hermex/internal/directory"
	"hermex/internal/ext"
	"hermex/internal/gateway"
	"hermex/internal/mapi"
	"hermex/internal/migrateops"
	"hermex/internal/nspi"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
	"hermex/internal/publicfolder"
	"hermex/internal/rop"
	"hermex/internal/sendas"
)

type twoPodPaths struct{ root string }

func (p twoPodPaths) MailboxRoots() []string          { return []string{filepath.Join(p.root, "users")} }
func (p twoPodPaths) HomedirFor(domain string) string { return filepath.Join(p.root, "domain", domain) }
func (p twoPodPaths) MaildirFor(email string) string {
	local, dom, found := strings.Cut(strings.ToLower(strings.TrimSpace(email)), "@")
	if !found {
		return ""
	}
	return filepath.Join(p.root, "users", dom, local)
}

type twoPodEnv struct {
	t        *testing.T
	dir      *directory.SQLDirectory
	secret   []byte
	pod0Root string
	pod1Root string
	aliceDir string
	bobDir   string
	teamDir  string
	ts0      *httptest.Server
	ts1      *httptest.Server
	gw0      *httptest.Server
	router0  *cluster.Router
	bridge0  *podbridge.Client
	pod1Saw  []string
}

func TestTwoPodCrossNodeBridgeAndFederation(t *testing.T) {
	dsn := os.Getenv("HERMEX_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("HERMEX_TEST_MYSQL_DSN not set; skipping two-pod MariaDB integration test")
	}
	env := setupTwoPodEnv(t, dsn)
	assertGatewayProxyAnd403(t, env)
	assertSendAsSentCopyAndDelegates(t, env)
	assertCrossPodPIMAndNSPI(t, env)
	assertPublicFoldersAndWrongServer(t, env)
	assertAdminStoreBayesAndBackup(t, env)
	assertLivePodMoveAndRemoteHealth(t, env)
}

func openTwoPodDB(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	cfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatalf("ParseDSN: %v", err)
	}
	dbName := cfg.DBName + "_twopod"
	cfg.DBName = ""
	boot, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatalf("sql.Open boot: %v", err)
	}
	if _, err := boot.Exec("CREATE DATABASE IF NOT EXISTS `" + dbName + "`"); err != nil {
		t.Fatalf("CREATE DATABASE %s: %v", dbName, err)
	}
	if err := boot.Close(); err != nil {
		t.Fatalf("close boot: %v", err)
	}
	cfg.DBName = dbName
	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatalf("sql.Open %s: %v", dbName, err)
	}
	t.Cleanup(func() {
		if cErr := db.Close(); cErr != nil {
			t.Errorf("close db: %v", cErr)
		}
	})
	resetTwoPodTables(t, db)
	return db
}

func resetTwoPodTables(t *testing.T, db *sql.DB) {
	t.Helper()
	if _, err := db.Exec("SET FOREIGN_KEY_CHECKS=0"); err != nil {
		t.Fatalf("FK off: %v", err)
	}
	rows, err := db.Query("SHOW TABLES")
	if err != nil {
		t.Fatalf("SHOW TABLES: %v", err)
	}
	var tables []string
	for rows.Next() {
		var name string
		if sErr := rows.Scan(&name); sErr != nil {
			t.Fatalf("scan table: %v", sErr)
		}
		tables = append(tables, name)
	}
	if rErr := rows.Err(); rErr != nil {
		t.Fatalf("rows Err: %v", rErr)
	}
	if cErr := rows.Close(); cErr != nil {
		t.Fatalf("close rows: %v", cErr)
	}
	for _, tbl := range tables {
		if _, dErr := db.Exec("DROP TABLE IF EXISTS `" + tbl + "`"); dErr != nil {
			t.Fatalf("drop %s: %v", tbl, dErr)
		}
	}
	if _, err := db.Exec("SET FOREIGN_KEY_CHECKS=1"); err != nil {
		t.Fatalf("FK on: %v", err)
	}
}

func setupTwoPodEnv(t *testing.T, dsn string) *twoPodEnv {
	t.Helper()
	db := openTwoPodDB(t, dsn)
	dir := directory.NewSQL(db)
	if err := dir.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	env := &twoPodEnv{
		t:        t,
		dir:      dir,
		secret:   []byte("twopod-test-shared-secret-012345"),
		pod0Root: t.TempDir(),
		pod1Root: t.TempDir(),
	}
	seedTwoPodDirectoryAndStores(t, env)
	startTwoPodHTTPServers(t, env)
	return env
}

func seedTwoPodDirectoryAndStores(t *testing.T, env *twoPodEnv) {
	t.Helper()
	p0 := twoPodPaths{root: env.pod0Root}
	p1 := twoPodPaths{root: env.pod1Root}
	domFedID, err := env.dir.CreateDomain("fed.test", p0.HomedirFor("fed.test"))
	if err != nil {
		t.Fatalf("CreateDomain fed.test: %v", err)
	}
	if _, err := env.dir.UpdateDomain(domFedID, directory.DomainUpdate{Homeserver: 0}); err != nil {
		t.Fatalf("UpdateDomain fed.test: %v", err)
	}
	domPub1ID, err := env.dir.CreateDomain("pubpod1.test", p1.HomedirFor("pubpod1.test"))
	if err != nil {
		t.Fatalf("CreateDomain pubpod1.test: %v", err)
	}
	if _, err := env.dir.UpdateDomain(domPub1ID, directory.DomainUpdate{Homeserver: 1}); err != nil {
		t.Fatalf("UpdateDomain pubpod1.test: %v", err)
	}

	env.aliceDir = p0.MaildirFor("alice@fed.test")
	env.bobDir = p1.MaildirFor("bob@fed.test")
	env.teamDir = p1.MaildirFor("team@fed.test")
	createTwoPodUser(t, env.dir, "alice@fed.test", env.aliceDir, 0, 0)
	createTwoPodUser(t, env.dir, "bob@fed.test", env.bobDir, 1, 0)
	createTwoPodUser(t, env.dir, "team@fed.test", env.teamDir, 1, 4)
	seedPod0AndPod1Mailboxes(t, env)
}

func createTwoPodUser(t *testing.T, dir *directory.SQLDirectory, email, maildir string, homeserver, status int) {
	t.Helper()
	if _, err := dir.CreateUser(email, "StrongTwoPod123!", maildir); err != nil {
		t.Fatalf("CreateUser %s: %v", email, err)
	}
	if ok, err := dir.UpdateUser(email, directory.UserUpdate{
		Status: status, Lang: "en", Homeserver: homeserver, DisplayType: 0,
		POP3IMAP: true, SMTP: true, Web: true, EAS: true, DAV: true, Sieve: true, JMAP: true,
	}); err != nil || !ok {
		t.Fatalf("UpdateUser %s hs=%d: ok=%t err=%v", email, homeserver, ok, err)
	}
}

func seedPod0AndPod1Mailboxes(t *testing.T, env *twoPodEnv) {
	t.Helper()
	st0, err := objectstore.Open(env.aliceDir)
	if err != nil {
		t.Fatalf("open alice: %v", err)
	}
	if _, aErr := st0.AppendMessage(int64(mapi.PrivateFIDInbox), []byte("From: c@fed.test\r\nSubject: Q1 plan\r\n\r\nquarterly planning doc\r\n"), time.Now(), 0); aErr != nil {
		t.Fatalf("append alice: %v", aErr)
	}
	if cErr := st0.Close(); cErr != nil {
		t.Fatalf("close alice: %v", cErr)
	}

	st1, err := objectstore.Open(env.bobDir)
	if err != nil {
		t.Fatalf("open bob: %v", err)
	}
	seedBobStoreData(t, st1)
	if cErr := st1.Close(); cErr != nil {
		t.Fatalf("close bob: %v", cErr)
	}

	stTeam, err := objectstore.Open(env.teamDir)
	if err != nil {
		t.Fatalf("open team: %v", err)
	}
	if err := stTeam.SetStoreOwners([]string{"alice@fed.test"}); err != nil {
		t.Fatalf("SetStoreOwners team: %v", err)
	}
	if cErr := stTeam.Close(); cErr != nil {
		t.Fatalf("close team: %v", cErr)
	}
}

func seedBobStoreData(t *testing.T, st *objectstore.Store) {
	t.Helper()
	mustNoErr(t, "SetSendAs", st.SetSendAs([]string{"alice@fed.test"}))
	mustNoErr(t, "SetSentCopyConfig", st.SetSentCopyConfig(objectstore.SentCopyConfig{ForSendAs: true, Exclusive: true}))
	mustNoErr(t, "SetOOFSettings", st.SetOOFSettings(objectstore.OOFSettings{Enabled: true, InternalReply: "Pod1 OOF"}))
	mustNoErr(t, "SetUserPhoto", st.SetUserPhoto([]byte("TWOPODJPEG")))
	mustNoErr(t, "SetSmimeIdentity", st.SetSmimeIdentity(objectstore.SmimeIdentity{Cert: testSelfCertDER(t)}))
	mustNoErr(t, "SetOpenPGPIdentity", st.SetOpenPGPIdentity(objectstore.OpenPGPIdentity{Mode: "server", PublicKey: "PGP-TWOPOD"}))
	mustNoErr(t, "ModifyPermissions", st.ModifyPermissions(int64(mapi.PrivateFIDCalendar), false, []objectstore.PermissionChange{
		{Op: objectstore.PermAdd, Username: "alice@fed.test", Rights: mapi.RightsReviewer},
	}))
	_, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte("From: alice@fed.test\r\nTo: bob@fed.test\r\nMessage-ID: <twopod-rc@fed.test>\r\nSubject: Hi\r\n\r\nBody\r\n"), time.Now(), 0)
	mustNoErr(t, "append inbox", err)
	_, err = st.AppendMessage(int64(mapi.PrivateFIDJunk), []byte("From: s@bad.test\r\nSubject: jackpot prize\r\n\r\nclaim free lottery jackpot\r\n"), time.Now(), 0)
	mustNoErr(t, "append junk", err)
}

func startTwoPodHTTPServers(t *testing.T, env *twoPodEnv) {
	t.Helper()
	pod1Mux := http.NewServeMux()
	h1 := podbridge.NewHandler(podbridge.HandlerConfig{
		Accounts: env.dir, Dir: env.dir, Paths: twoPodPaths{root: env.pod1Root},
		ExtraRoots: []string{env.pod0Root},
		Pub:        publicfolder.New(twoPodPaths{root: env.pod1Root}), Secret: env.secret, NodeID: 1,
		FreeBusy: func(_ *objectstore.Store, s, e time.Time, _ bool) ([]podbridge.FreeBusyEvent, error) {
			return []podbridge.FreeBusyEvent{{StartTime: s.UTC().Format(time.RFC3339), EndTime: e.UTC().Format(time.RFC3339), BusyType: "Busy", Status: 2}}, nil
		},
		HealthProbe: func(context.Context) ([]podbridge.HealthProbeItem, error) {
			return []podbridge.HealthProbeItem{{Name: "imap", Status: "Up", Version: "test-v1", URL: "http://127.0.0.1:8702/healthz"}}, nil
		},
	})
	pod1Mux.Handle(podbridge.Prefix, h1)
	pod1Mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if _, _, hopOK := cluster.InboundHop(r, env.secret, time.Now()); !hopOK {
			http.Error(w, "missing cluster hop auth", http.StatusForbidden)
			return
		}
		env.pod1Saw = append(env.pod1Saw, r.URL.RequestURI())
		w.WriteHeader(http.StatusOK)
		if _, err := io.WriteString(w, "pod1-ok"); err != nil {
			t.Errorf("write pod1-ok: %v", err)
		}
	})
	env.ts1 = httptest.NewServer(pod1Mux)
	t.Cleanup(env.ts1.Close)

	h0 := podbridge.NewHandler(podbridge.HandlerConfig{
		Accounts: env.dir, Dir: env.dir, Paths: twoPodPaths{root: env.pod0Root},
		Pub: publicfolder.New(twoPodPaths{root: env.pod0Root}), Secret: env.secret, NodeID: 0,
	})
	env.ts0 = httptest.NewServer(h0)
	t.Cleanup(env.ts0.Close)

	mustNoErr(t, "UpsertServer 0", env.dir.UpsertServer(directory.Server{
		ID: 0, Name: "pod0", Hostname: "pod0.fed.test", InternalHTTPURL: env.ts0.URL, Enabled: true, IsDefault: true,
	}))
	mustNoErr(t, "UpsertServer 1", env.dir.UpsertServer(directory.Server{
		ID: 1, Name: "pod1", Hostname: "pod1.fed.test", InternalHTTPURL: env.ts1.URL, Enabled: true,
	}))

	env.router0 = cluster.NewRouter(0, false, env.dir, env.dir, nil)
	env.router0.SetDomainLookup(env.dir)
	env.bridge0 = podbridge.NewClient(env.router0, env.secret, nil)
	env.dir.SetClusterHooks(env.bridge0)
	t.Cleanup(func() { env.dir.SetClusterHooks(nil) })

	gwHandler := gateway.WithClusterProxy(gateway.ClusterProxyConfig{
		Router: env.router0, InternalSecret: env.secret,
	}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := io.WriteString(w, "pod0-local"); err != nil {
			t.Errorf("write pod0-local: %v", err)
		}
	}))
	env.gw0 = httptest.NewServer(gwHandler)
	t.Cleanup(env.gw0.Close)
}

func assertGatewayProxyAnd403(t *testing.T, env *twoPodEnv) {
	t.Helper()
	// Hostile unsigned podbridge call rejected with 403.
	uResp, err := http.Post(env.ts1.URL+podbridge.PathAdminStore, "application/json", strings.NewReader(`{"op":"get_oof","maildir":"`+env.bobDir+`"}`))
	mustNoErr(t, "unsigned POST", err)
	mustNoErr(t, "close unsigned", uResp.Body.Close())
	if uResp.StatusCode != http.StatusForbidden {
		t.Fatalf("unsigned podbridge status = %d, want 403", uResp.StatusCode)
	}

	// Gateway proxies bob@fed.test Basic auth and shared ?owner=bob@fed.test onto pod 1.
	req, err := http.NewRequest(http.MethodGet, env.gw0.URL+"/dav/calendars/bob@fed.test/calendar/", nil)
	mustNoErr(t, "new DAV req", err)
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("bob@fed.test:StrongTwoPod123!")))
	resp, err := http.DefaultClient.Do(req)
	mustNoErr(t, "gateway Do", err)
	body, rErr := io.ReadAll(resp.Body)
	mustNoErr(t, "read gw body", rErr)
	mustNoErr(t, "close gw body", resp.Body.Close())
	if resp.StatusCode != http.StatusOK || string(body) != "pod1-ok" {
		t.Fatalf("gateway proxy = (%d, %q), want (200, pod1-ok)", resp.StatusCode, string(body))
	}
}

func assertSendAsSentCopyAndDelegates(t *testing.T, env *twoPodEnv) {
	t.Helper()
	sendas.EnableClusterBridge(env.bridge0)
	t.Cleanup(sendas.DisableClusterBridge)
	if !sendas.Allows(env.dir, "alice@fed.test", "bob@fed.test") {
		t.Fatal("sendas.Allows(alice -> bob on pod 1) = false, want true")
	}
	only, remote := env.bridge0.FileRemoteSentCopy("bob@fed.test", "alice@fed.test", []byte("From: bob@fed.test\r\nSubject: TwoPodSent\r\n\r\nBody\r\n"), time.Now())
	if !remote || !only {
		t.Fatalf("FileRemoteSentCopy = (%v, %v), want (true, true)", only, remote)
	}
	mustNoErr(t, "SetRemoteDelegates", env.bridge0.SetRemoteDelegates(1, "bob@fed.test", []string{"alice@fed.test"}, true))
	dels, err := env.bridge0.GetRemoteDelegates(1, "bob@fed.test")
	if err != nil || len(dels) != 1 || dels[0] != "alice@fed.test" {
		t.Fatalf("GetRemoteDelegates = (%v, %v)", dels, err)
	}
	mustNoErr(t, "ReleaseQuarantine", env.bridge0.ReleaseQuarantine(context.Background(), 1, "bob@fed.test", 1))
}

func assertCrossPodPIMAndNSPI(t *testing.T, env *twoPodEnv) {
	t.Helper()
	assertCrossPodAvailabilityAndInfo(t, env)
	assertCrossPodSecurityAndShared(t, env)
	ns := nspi.NewServer(env.dir, mapi.GUID{Data1: 1})
	ns.SetBridge(env.bridge0)
	if ns.Bridge == nil {
		t.Fatal("NSPI bridge not attached")
	}
}

func assertCrossPodAvailabilityAndInfo(t *testing.T, env *twoPodEnv) {
	t.Helper()
	ctx := context.Background()
	fb, err := env.bridge0.QueryFreeBusy(ctx, 1, podbridge.FreeBusyReq{
		Caller: "alice@fed.test", Target: "bob@fed.test", Start: time.Now().Add(-time.Hour), End: time.Now().Add(time.Hour),
	})
	if err != nil || !fb.Allowed || len(fb.Events) != 1 {
		t.Fatalf("QueryFreeBusy = (%+v, %v)", fb, err)
	}
	if tip, tErr := env.bridge0.GetMailTips(ctx, 1, "bob@fed.test", time.Now().Unix()); tErr != nil || tip != "Pod1 OOF" {
		t.Fatalf("GetMailTips = (%q, %v)", tip, tErr)
	}
	if pic, pErr := env.bridge0.GetPhoto(ctx, 1, "bob@fed.test"); pErr != nil || string(pic) != "TWOPODJPEG" {
		t.Fatalf("GetPhoto = (%q, %v)", pic, pErr)
	}
}

func assertCrossPodSecurityAndShared(t *testing.T, env *twoPodEnv) {
	t.Helper()
	ctx := context.Background()
	if cert, cErr := env.bridge0.GetSmimeCert(ctx, 1, "bob@fed.test"); cErr != nil || len(cert) == 0 {
		t.Fatalf("GetSmimeCert = (%d, %v)", len(cert), cErr)
	}
	if pgp, kErr := env.bridge0.GetOpenPGPKey(ctx, 1, "bob@fed.test"); kErr != nil || pgp != "PGP-TWOPOD" {
		t.Fatalf("GetOpenPGPKey = (%q, %v)", pgp, kErr)
	}
	if pr, prErr := env.bridge0.ProbeSharedMailbox(ctx, 1, "alice@fed.test", "team@fed.test"); prErr != nil || !pr.CanOpen || !pr.IsOwner {
		t.Fatalf("ProbeSharedMailbox team = (%+v, %v)", pr, prErr)
	}
	if rs, rErr := env.bridge0.RecallMessage(ctx, 1, podbridge.RecallReq{Target: "bob@fed.test", MessageID: "<twopod-rc@fed.test>", Sender: "alice@fed.test"}); rErr != nil || rs != "recalled" {
		t.Fatalf("RecallMessage = (%q, %v)", rs, rErr)
	}
}

func assertPublicFoldersAndWrongServer(t *testing.T, env *twoPodEnv) {
	t.Helper()
	assertRemotePublicFolderTwoPod(t, env)
	assertROPLogonWrongServerTwoPod(t, env)
}

func assertRemotePublicFolderTwoPod(t *testing.T, env *twoPodEnv) {
	t.Helper()
	pub0 := publicfolder.New(twoPodPaths{root: env.pod0Root})
	pub0.SetBridge(podbridge.NewPublicFolderBridge(env.bridge0))
	fid, err := pub0.CreateFolder("pubpod1.test", "TwoPodBoard")
	if err != nil || fid == 0 {
		t.Fatalf("remote public folder CreateFolder = (%d, %v)", fid, err)
	}
	if _, statErr := os.Stat(filepath.Join(env.pod0Root, "domain", "pubpod1.test", "objects.sqlite3")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("pod 0 unexpectedly created local public store for remote domain pubpod1.test: %v", statErr)
	}
}

func assertROPLogonWrongServerTwoPod(t *testing.T, env *twoPodEnv) {
	t.Helper()
	sess := rop.NewSession(env.aliceDir, env.dir, "alice@fed.test", rop.WithClusterRouter(env.router0))
	defer sess.Close()
	essdn := "/o=First Organization/ou=Exchange Administrative Group/cn=Recipients/cn=bob@fed.test"
	resp, handles := sess.Dispatch(buildWrongServerLogonReq(0, 0x01, essdn), []uint32{0xFFFFFFFF})
	p := ext.NewPull(resp, ext.FlagUTF16)
	ropID, e1 := p.Uint8()
	hidx, e2 := p.Uint8()
	rv, e3 := p.Uint32()
	if e1 != nil || e2 != nil || e3 != nil || ropID != 0xFE || hidx != 0 || rv != 0x00000478 || handles[0] != 0xFFFFFFFF {
		t.Fatalf("RopLogon remote response = (rop=%#x hidx=%d rv=%#x handles=%#x errs=%v/%v/%v), want ecWrongServer 0x478", ropID, hidx, rv, handles[0], e1, e2, e3)
	}
}

func assertAdminStoreBayesAndBackup(t *testing.T, env *twoPodEnv) {
	t.Helper()
	assertAdminStoreAndBayesTwoPod(t, env)
	assertAdminOpsAndBackupTwoPod(t, env)
}

func assertAdminStoreAndBayesTwoPod(t *testing.T, env *twoPodEnv) {
	t.Helper()
	st1, err := objectstore.OpenExisting(env.bobDir)
	mustNoErr(t, "open bob for spam", err)
	_, aErr := st1.AppendMessage(int64(mapi.PrivateFIDJunk), []byte("From: s@bad.test\r\nSubject: free prize\r\n\r\nclaim lottery jackpot\r\n"), time.Now(), 0)
	mustNoErr(t, "append spam bob", aErr)
	mustNoErr(t, "close bob", st1.Close())

	ms := admin.NewClusterMailboxStore(admin.NewMailboxStore(), env.bridge0, env.dir)
	oof, oErr := ms.GetOOFSettings(env.bobDir)
	if oErr != nil || oof.InternalReply != "Pod1 OOF" {
		t.Fatalf("ClusterMailboxStore GetOOFSettings = (%+v, %v)", oof, oErr)
	}
	col, bErr := env.bridge0.CollectBayes(context.Background(), 1)
	if bErr != nil || col.Mailboxes == 0 || col.Model == nil || col.Model.SpamMsgs < 1 {
		t.Fatalf("CollectBayes(1) = (%+v, %v)", col, bErr)
	}
	merged := antispam.NewBayesModel()
	merged.Merge(col.Model)
	if merged.SpamMsgs < 1 {
		t.Fatalf("merged SpamMsgs = %d, want >= 1", merged.SpamMsgs)
	}
}

func assertAdminOpsAndBackupTwoPod(t *testing.T, env *twoPodEnv) {
	t.Helper()
	ctx := context.Background()
	chk, cErr := env.bridge0.AdminOps(ctx, 1, podbridge.AdminOpsReq{Op: "check"})
	if cErr != nil || chk.Checked == 0 || chk.Issues != 0 {
		t.Fatalf("AdminOps(check node 1) = (%+v, %v)", chk, cErr)
	}
	var tgz bytes.Buffer
	mustNoErr(t, "StreamBackupArchive", env.bridge0.StreamBackupArchive(ctx, 1, podbridge.BackupStreamReq{
		NodeID: 1, IncludePublic: true, Domains: []string{"fed.test", "pubpod1.test"},
	}, &tgz))
	assertTarContainsSuffix(t, &tgz, "objects.sqlite3")
}

func assertTarContainsSuffix(t *testing.T, tgz *bytes.Buffer, suffix string) {
	t.Helper()
	gr, err := gzip.NewReader(tgz)
	mustNoErr(t, "gzip reader", err)
	defer func() { mustNoErr(t, "gzip close", gr.Close()) }()
	tr := tar.NewReader(gr)
	for {
		hdr, tErr := tr.Next()
		if errors.Is(tErr, io.EOF) {
			break
		}
		mustNoErr(t, "tar Next", tErr)
		if strings.HasSuffix(hdr.Name, suffix) {
			return
		}
	}
	t.Fatalf("tar archive missing %s", suffix)
}

func buildWrongServerLogonReq(hindex, logonFlags uint8, essdn string) []byte {
	rb := ext.NewPush(ext.FlagUTF16)
	rb.Uint8(0xFE)
	rb.Uint8(0)
	rb.Uint8(hindex)
	rb.Uint8(logonFlags)
	rb.Uint32(0)
	rb.Uint32(0)
	raw := append([]byte(essdn), 0)
	rb.Uint16(uint16(len(raw)))
	rb.Raw(raw)
	return rb.Bytes()
}

func testSelfCertDER(t *testing.T) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	mustNoErr(t, "rsa key", err)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "bob@fed.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	mustNoErr(t, "CreateCertificate", err)
	return der
}

func mustNoErr(t *testing.T, label string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", label, err)
	}
}

func assertRemoteHealthProbe(t *testing.T, env *twoPodEnv) {
	t.Helper()
	hr, hErr := env.bridge0.AdminHealth(context.Background(), 1)
	if hErr != nil || hr.NodeID != 1 || len(hr.Results) != 1 || hr.Results[0].Name != "imap" {
		t.Fatalf("AdminHealth(1) = (%+v, %v)", hr, hErr)
	}
}

func seedMoverSourceStore(t *testing.T, env *twoPodEnv) string {
	t.Helper()
	moverMaildir := filepath.Join(env.pod0Root, "users", "fed.test", "mover")
	if _, err := env.dir.CreateUser("mover@fed.test", "StrongTwoPod123!", moverMaildir); err != nil {
		t.Fatalf("CreateUser mover: %v", err)
	}
	st, err := objectstore.Open(moverMaildir)
	mustNoErr(t, "open mover src", err)
	if _, aErr := st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte("From: ext@example.net\r\nSubject: LiveMovedMail\r\n\r\npayload\r\n"), time.Now(), 0); aErr != nil {
		t.Fatalf("append mover msg: %v", aErr)
	}
	mustNoErr(t, "close mover src", st.Close())
	return moverMaildir
}

func assertMovedStoreOnTarget(t *testing.T, env *twoPodEnv, moverMaildir string) {
	t.Helper()
	dstSt, oErr := objectstore.OpenExisting(moverMaildir)
	mustNoErr(t, "open dst moved store", oErr)
	defer func() { mustNoErr(t, "close dst store", dstSt.Close()) }()
	msgs, lErr := dstSt.ListMessages(int64(mapi.PrivateFIDInbox))
	mustNoErr(t, "list moved inbox", lErr)
	if len(msgs) != 1 || msgs[0].Subject != "LiveMovedMail" {
		t.Fatalf("moved inbox msgs = %+v", msgs)
	}
	uAfter, uOK, uErr := env.dir.GetUser("mover@fed.test")
	if uErr != nil || !uOK || uAfter.Homeserver != 1 {
		t.Fatalf("user homeserver after move = (%+v, ok=%t, err=%v)", uAfter, uOK, uErr)
	}
}

func assertLivePodMoveAndRemoteHealth(t *testing.T, env *twoPodEnv) {
	t.Helper()
	assertRemoteHealthProbe(t, env)
	moverMaildir := seedMoverSourceStore(t, env)

	// Shared single-host filesystem test uses keep_source=true (same physical temp path);
	// cleanup removal on separate pods is covered in migrateops/worker_test.go.
	optsRaw := `{"source_node":0,"target_node":1,"keep_source":true}`
	jobID, err := env.dir.CreateMigrationJob(directory.MigrationJob{
		Kind: directory.MigrationKindPodMove, DomainID: 1, TargetEmail: "mover@fed.test",
		SourceHost: "pod-0 -> pod-1", OptionsJSON: optsRaw, CreatedBy: "test",
	})
	mustNoErr(t, "create move job", err)

	job, ok, gErr := env.dir.GetMigrationJob(jobID)
	if gErr != nil || !ok {
		t.Fatalf("GetMigrationJob = (%v, %v)", ok, gErr)
	}
	prog, mErr := migrateops.RunPodMove(context.Background(), migrateops.PodMoveDeps{
		Users: env.dir, MoveStore: env.dir, Bridge: env.bridge0, SkipDrain: true,
	}, job, func(p directory.MigrationProgress) {
		if uErr := env.dir.UpdateMigrationProgress(jobID, p); uErr != nil {
			t.Errorf("UpdateMigrationProgress: %v", uErr)
		}
	})
	mustNoErr(t, "RunPodMove", mErr)
	if prog.CopiedItems == 0 {
		t.Fatalf("expected moved message count > 0, got %+v", prog)
	}
	assertMovedStoreOnTarget(t, env, moverMaildir)
}
