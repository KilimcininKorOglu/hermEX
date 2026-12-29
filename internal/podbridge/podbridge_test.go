package podbridge

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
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

	"hermex/internal/cluster"
	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
	"hermex/internal/publicfolder"
	"hermex/internal/roomkiosk"
)

type bridgePaths struct {
	root string
}

func (p bridgePaths) MailboxRoots() []string          { return []string{filepath.Join(p.root, "users")} }
func (p bridgePaths) HomedirFor(domain string) string { return filepath.Join(p.root, "domain", domain) }

type bridgeServerSource struct {
	srv []directory.Server
}

func (s bridgeServerSource) ListServers() ([]directory.Server, error) { return s.srv, nil }

type bridgeAccounts struct {
	accounts directory.StaticAccounts
	routes   map[string]struct {
		dir string
		hs  int
	}
}

func (a bridgeAccounts) Resolve(addr string) (string, bool) {
	r, ok := a.routes[strings.ToLower(addr)]
	if ok {
		return r.dir, true
	}
	return a.accounts.Resolve(addr)
}

func (a bridgeAccounts) Authenticate(u, pw string) (string, bool) {
	return a.accounts.Authenticate(u, pw)
}

func (a bridgeAccounts) MayImpersonate(c, t string) (bool, error) { return false, nil }
func (a bridgeAccounts) SameScope(c, o string) (bool, error)      { return true, nil }

func (a bridgeAccounts) ResolveRoute(addr string) (string, int, bool) {
	r, ok := a.routes[strings.ToLower(addr)]
	return r.dir, r.hs, ok
}

type bridgeHarness struct {
	root   string
	bobDir string
	secret []byte
	ts     *httptest.Server
	client *Client
}

func newBridgeHarness(t *testing.T, nodeID int) *bridgeHarness {
	t.Helper()
	root := t.TempDir()
	bobDir := filepath.Join(root, "users", "bob")
	routes := map[string]struct {
		dir string
		hs  int
	}{
		"bob@hermex.test":   {dir: bobDir, hs: nodeID},
		"carol@hermex.test": {dir: filepath.Join(root, "users", "carol"), hs: 9},
	}
	acct := bridgeAccounts{routes: routes}
	secret := []byte("podbridge-test-secret-0123456789")
	paths := bridgePaths{root: root}
	h := NewHandler(HandlerConfig{
		Accounts: acct,
		Paths:    paths,
		Pub:      publicfolder.New(paths),
		Secret:   secret,
		NodeID:   nodeID,
		DataDir:  root,
		FreeBusy: func(_ *objectstore.Store, s, e time.Time, _ bool) ([]FreeBusyEvent, error) {
			return []FreeBusyEvent{{StartTime: s.UTC().Format(time.RFC3339), EndTime: e.UTC().Format(time.RFC3339), BusyType: "Busy", Status: 2}}, nil
		},
		MetricsScrape: func(_ context.Context) ([]NamedMetricStream, error) {
			return []NamedMetricStream{{Service: "imap", Body: "# TYPE sample_g gauge\nsample_g 1\n"}}, nil
		},
	})
	ts := httptest.NewTLSServer(h)
	t.Cleanup(ts.Close)

	router := cluster.NewRouter(0, false, bridgeServerSource{srv: []directory.Server{
		{ID: 0, Name: "pod0", Enabled: true, InternalHTTPURL: "https://pod0.invalid"},
		{ID: nodeID, Name: "pod1", Enabled: true, InternalHTTPURL: ts.URL},
		{ID: 9, Name: "pod9", Enabled: true, InternalHTTPURL: ts.URL},
	}}, acct, nil)

	return &bridgeHarness{
		root: root, bobDir: bobDir, secret: secret, ts: ts,
		client: NewClient(router, secret, nil),
	}
}

func mustSelfCertDER(t *testing.T) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "bob@hermex.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func mustBridgeOK(t *testing.T, label string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", label, err)
	}
}

func TestPodBridgeSecurityAndPathGuards(t *testing.T) {
	bh := newBridgeHarness(t, 1)
	mustBridgeOK(t, "provision bob", bh.client.ProvisionRemoteMailbox(1, bh.bobDir))
	cl := bh.ts.Client()

	respGet, err := cl.Get(bh.ts.URL + PathPhoto)
	mustBridgeOK(t, "GET", err)
	mustBridgeOK(t, "close GET", respGet.Body.Close())
	if respGet.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET status = %d, want 405", respGet.StatusCode)
	}

	sig, err := cluster.SignHeader(bh.secret, 1, "", time.Now())
	mustBridgeOK(t, "SignHeader", err)
	photoBody := `{"target":"bob@hermex.test"}`
	assertPostGuard(t, cl, bh.ts.URL+PathPhoto, photoBody, "", "0123456789abcdef0123456789abcdef", http.StatusForbidden)
	assertPostGuard(t, cl, bh.ts.URL+PathPhoto, photoBody, sig, "", http.StatusForbidden)
	assertPostGuard(t, cl, bh.ts.URL+PathPhoto, photoBody, sig, "0123456789abcdef0123456789abcdef", http.StatusOK)
	assertPostGuard(t, cl, bh.ts.URL+PathPhoto, photoBody, sig, "0123456789abcdef0123456789abcdef", http.StatusForbidden)
	assertPostGuard(t, cl, bh.ts.URL+PathProvision, `{"path":"/etc/passwd"}`, sig, "fedcba9876543210fedcba9876543210", http.StatusForbidden)

	if grant, remote := bh.client.CheckSendAsGrant("carol@hermex.test", []string{"alice@hermex.test"}); !remote || grant != "none" {
		t.Fatalf("wrong-node user CheckSendAsGrant = (%q, %v), want (none, true)", grant, remote)
	}
}

func assertPostGuard(t *testing.T, cl *http.Client, endpoint, body, auth, nonce string, want int) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
	mustBridgeOK(t, "NewRequest", err)
	if auth != "" {
		req.Header.Set(cluster.HeaderInternalAuth, auth)
	}
	if nonce != "" {
		req.Header.Set(NonceHeader, nonce)
	}
	resp, err := cl.Do(req)
	mustBridgeOK(t, "Do", err)
	mustBridgeOK(t, "Close", resp.Body.Close())
	if resp.StatusCode != want {
		t.Fatalf("%s status = %d, want %d", endpoint, resp.StatusCode, want)
	}
}

func TestPodBridgeProtocolAndDirectoryRPCs(t *testing.T) {
	bh := newBridgeHarness(t, 1)
	ctx := context.Background()

	if err := bh.client.ProvisionRemoteMailbox(1, bh.bobDir); err != nil {
		t.Fatalf("ProvisionRemoteMailbox: %v", err)
	}
	seedRemoteMailboxState(t, bh.bobDir)
	assertDelegateAndSendGrantRPC(t, bh)
	assertIdentityAndRecallRPC(t, ctx, bh)

	if err := bh.client.RemoveRemoteMaildir(1, bh.bobDir); err != nil {
		t.Fatalf("RemoveRemoteMaildir: %v", err)
	}
	if _, statErr := os.Stat(bh.bobDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("removed maildir still exists: %v", statErr)
	}
}

func seedRemoteMailboxState(t *testing.T, bobDir string) {
	t.Helper()
	st, err := objectstore.OpenExisting(bobDir)
	mustBridgeOK(t, "OpenExisting", err)
	defer func() { mustBridgeOK(t, "Close", st.Close()) }()

	mustBridgeOK(t, "SetSendAs", st.SetSendAs([]string{"alice@hermex.test"}))
	mustBridgeOK(t, "SetSentCopyConfig", st.SetSentCopyConfig(objectstore.SentCopyConfig{ForSendAs: true, Exclusive: true}))
	mustBridgeOK(t, "SetOOFSettings", st.SetOOFSettings(objectstore.OOFSettings{Enabled: true, InternalReply: "Away on pod 1"}))
	mustBridgeOK(t, "SetUserPhoto", st.SetUserPhoto([]byte("JPEGDATA")))
	mustBridgeOK(t, "SetSmimeIdentity", st.SetSmimeIdentity(objectstore.SmimeIdentity{Cert: mustSelfCertDER(t)}))
	mustBridgeOK(t, "SetOpenPGPIdentity", st.SetOpenPGPIdentity(objectstore.OpenPGPIdentity{Mode: "server", PublicKey: "PGP-ARMOR"}))
	seedRemotePermsAndMsgs(t, st)
}

func seedRemotePermsAndMsgs(t *testing.T, st *objectstore.Store) {
	t.Helper()
	err := st.ModifyPermissions(int64(mapi.PrivateFIDCalendar), false, []objectstore.PermissionChange{
		{Op: objectstore.PermAdd, Username: "alice@hermex.test", Rights: mapi.RightsReviewer},
	})
	mustBridgeOK(t, "ModifyPermissions", err)
	raw := "From: alice@hermex.test\r\nTo: bob@hermex.test\r\nMessage-ID: <recall-1@hermex.test>\r\nSubject: Hi\r\n\r\nBody\r\n"
	_, err = st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte(raw), time.Now(), 0)
	mustBridgeOK(t, "AppendInbox", err)
	_, err = st.AppendMessage(int64(mapi.PrivateFIDJunk), []byte("From: s@bad.test\r\nSubject: Q\r\n\r\nBody\r\n"), time.Now(), 0)
	mustBridgeOK(t, "AppendJunk", err)
}

func assertDelegateAndSendGrantRPC(t *testing.T, bh *bridgeHarness) {
	t.Helper()
	if err := bh.client.SetRemoteDelegates(1, "bob@hermex.test", []string{"alice@hermex.test"}, true); err != nil {
		t.Fatalf("SetRemoteDelegates: %v", err)
	}
	dels, err := bh.client.GetRemoteDelegates(1, "bob@hermex.test")
	if err != nil || len(dels) != 1 || dels[0] != "alice@hermex.test" {
		t.Fatalf("GetRemoteDelegates = (%v, %v)", dels, err)
	}
	if grant, remote := bh.client.CheckSendAsGrant("bob@hermex.test", []string{"alice@hermex.test"}); !remote || grant != "send-as" {
		t.Fatalf("CheckSendAsGrant = (%q, %v), want (send-as, true)", grant, remote)
	}
	only, remote := bh.client.FileRemoteSentCopy("bob@hermex.test", "alice@hermex.test",
		[]byte("From: bob@hermex.test\r\nSubject: Sent\r\n\r\nBody\r\n"), time.Now())
	if !remote || !only {
		t.Fatalf("FileRemoteSentCopy = (%v, %v), want (true, true)", only, remote)
	}
}

func assertIdentityAndRecallRPC(t *testing.T, ctx context.Context, bh *bridgeHarness) {
	t.Helper()
	fb, err := bh.client.QueryFreeBusy(ctx, 1, FreeBusyReq{
		Caller: "alice@hermex.test", Target: "bob@hermex.test",
		Start: time.Now().Add(-time.Hour), End: time.Now().Add(time.Hour), Detailed: true,
	})
	if err != nil || !fb.Allowed || len(fb.Events) != 1 || fb.WorkingHours == nil {
		t.Fatalf("QueryFreeBusy = (%+v, %v)", fb, err)
	}
	assertPublicCalendarRPC(t, ctx, bh)
	assertMailTipsAndPhotoRPC(t, ctx, bh)
	assertCertKeyAndRecallRPC(t, ctx, bh)
}

func assertMailTipsAndPhotoRPC(t *testing.T, ctx context.Context, bh *bridgeHarness) {
	t.Helper()
	if tip, tErr := bh.client.GetMailTips(ctx, 1, "bob@hermex.test", time.Now().Unix()); tErr != nil || tip != "Away on pod 1" {
		t.Fatalf("GetMailTips = (%q, %v)", tip, tErr)
	}
	if detail, dErr := bh.client.GetMailTipsDetail(ctx, 1, "bob@hermex.test", time.Now().Unix()); dErr != nil || detail.ActiveOOF != "Away on pod 1" {
		t.Fatalf("GetMailTipsDetail = (%+v, %v)", detail, dErr)
	}
	if pic, pErr := bh.client.GetPhoto(ctx, 1, "bob@hermex.test"); pErr != nil || string(pic) != "JPEGDATA" {
		t.Fatalf("GetPhoto = (%q, %v)", pic, pErr)
	}
}

func assertPublicCalendarRPC(t *testing.T, ctx context.Context, bh *bridgeHarness) {
	t.Helper()
	pubReq := PublicCalendarReq{
		User:        "bob@hermex.test",
		CalendarID:  "primary",
		DetailLevel: "limited",
		Start:       time.Now().Add(-24 * time.Hour),
		End:         time.Now().Add(24 * time.Hour),
	}
	pubResp, pubErr := bh.client.FetchRemotePublicCalendar(ctx, 1, pubReq)
	if pubErr != nil || pubResp.CalendarName == "" {
		t.Fatalf("FetchRemotePublicCalendar = (%+v, %v)", pubResp, pubErr)
	}
}

func assertCertKeyAndRecallRPC(t *testing.T, ctx context.Context, bh *bridgeHarness) {
	t.Helper()
	if cert, cErr := bh.client.GetSmimeCert(ctx, 1, "bob@hermex.test"); cErr != nil || len(cert) == 0 {
		t.Fatalf("GetSmimeCert = (%d bytes, %v)", len(cert), cErr)
	}
	if key, kErr := bh.client.GetOpenPGPKey(ctx, 1, "bob@hermex.test"); kErr != nil || key != "PGP-ARMOR" {
		t.Fatalf("GetOpenPGPKey = (%q, %v)", key, kErr)
	}
	if pr, prErr := bh.client.ProbeSharedMailbox(ctx, 1, "alice@hermex.test", "bob@hermex.test"); prErr != nil || !pr.CanOpen {
		t.Fatalf("ProbeSharedMailbox = (%+v, %v)", pr, prErr)
	}
	if st, rErr := bh.client.RecallMessage(ctx, 1, RecallReq{
		Target: "bob@hermex.test", MessageID: "<recall-1@hermex.test>", Sender: "alice@hermex.test",
	}); rErr != nil || st != "recalled" {
		t.Fatalf("RecallMessage = (%q, %v), want recalled", st, rErr)
	}
	mustBridgeOK(t, "ReleaseQuarantine", bh.client.ReleaseQuarantine(ctx, 1, "bob@hermex.test", 1))
}

func TestPodBridgeAdminAndStreamingOps(t *testing.T) {
	bh := newBridgeHarness(t, 1)
	ctx := context.Background()
	if err := bh.client.ProvisionRemoteMailbox(1, bh.bobDir); err != nil {
		t.Fatal(err)
	}
	assertAdminStoreAndArchiveOps(t, ctx, bh)
	assertAdminOpsAndBackupStream(t, ctx, bh)
}

func assertAdminStoreAndArchiveOps(t *testing.T, ctx context.Context, bh *bridgeHarness) {
	t.Helper()
	if _, err := bh.client.AdminStore(ctx, 1, AdminStoreReq{
		Op: "set_quota", Maildir: bh.bobDir, Quota: &objectstore.QuotaLimits{ReceiveKB: 2048, SendKB: 1024},
	}); err != nil {
		t.Fatalf("set_quota: %v", err)
	}
	gotQ, err := bh.client.AdminStore(ctx, 1, AdminStoreReq{Op: "get_quota", Maildir: bh.bobDir})
	if err != nil || gotQ.Quota == nil || gotQ.Quota.ReceiveKB != 2048 {
		t.Fatalf("get_quota = (%+v, %v)", gotQ, err)
	}

	mboxData := "From alice@hermex.test Mon Jan  1 00:00:00 2024\r\nFrom: alice@hermex.test\r\nSubject: Migrated\r\nMessage-ID: <m1@hermex.test>\r\n\r\nHello\r\n"
	stats, err := bh.client.AdminImportStream(ctx, 1, ImportParams{
		Email: "bob@hermex.test", Maildir: bh.bobDir, Format: "mbox",
	}, strings.NewReader(mboxData))
	if err != nil || stats.Copied != 1 {
		t.Fatalf("AdminImportStream = (%+v, %v), want Copied=1", stats, err)
	}
	var exported bytes.Buffer
	if err := bh.client.AdminExportStream(ctx, 1, ExportParams{
		Email: "bob@hermex.test", Maildir: bh.bobDir, Format: "mbox",
	}, &exported); err != nil || !strings.Contains(exported.String(), "Subject: Migrated") {
		t.Fatalf("AdminExportStream err=%v len=%d", err, exported.Len())
	}
	assertAdminContactsStream(t, ctx, bh)
}

func assertAdminContactsStream(t *testing.T, ctx context.Context, bh *bridgeHarness) {
	t.Helper()
	vcardData := "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Pod Contact\r\nEMAIL:podcontact@hermex.test\r\nUID:pod-c-1\r\nEND:VCARD\r\n"
	csum, err := bh.client.AdminImportContactsStream(ctx, 1, ImportParams{
		Email: "bob@hermex.test", Maildir: bh.bobDir, Format: "vcf", DuplicatePolicy: "skip",
	}, strings.NewReader(vcardData))
	if err != nil || csum.Created != 1 {
		t.Fatalf("AdminImportContactsStream = (%+v, %v), want Created=1", csum, err)
	}
	var expVCF bytes.Buffer
	if err := bh.client.AdminExportStream(ctx, 1, ExportParams{
		Email: "bob@hermex.test", Maildir: bh.bobDir, Format: "vcf", Version: "4.0",
	}, &expVCF); err != nil || !strings.Contains(expVCF.String(), "podcontact@hermex.test") {
		t.Fatalf("AdminExportStream vcf err=%v body=%s", err, expVCF.String())
	}
}

func assertAdminOpsAndBackupStream(t *testing.T, ctx context.Context, bh *bridgeHarness) {
	t.Helper()
	chk, err := bh.client.AdminOps(ctx, 1, AdminOpsReq{Op: "check", Maildir: bh.bobDir})
	if err != nil || chk.Clean != 1 {
		t.Fatalf("AdminOps(check) = (%+v, %v), want Clean=1", chk, err)
	}
	bf, err := bh.client.AdminOps(ctx, 1, AdminOpsReq{Op: "backfill", Maildir: bh.bobDir})
	if err != nil || bf.Checked != 1 {
		t.Fatalf("AdminOps(backfill) = (%+v, %v)", bf, err)
	}
	assertBackfillSearchOp(t, ctx, bh)
	var tgz bytes.Buffer
	mustBridgeOK(t, "StreamBackupArchive", bh.client.StreamBackupArchive(ctx, 1, BackupStreamReq{NodeID: 1, TargetMaildir: bh.bobDir}, &tgz))
	assertTarGzContains(t, &tgz, "objects.sqlite3")
	mresp, err := bh.client.AdminMetrics(ctx, 1)
	if err != nil || mresp.NodeID != 1 || len(mresp.Streams) != 1 || mresp.Streams[0].Service != "imap" {
		t.Fatalf("AdminMetrics = (%+v, %v)", mresp, err)
	}
}

func assertBackfillSearchOp(t *testing.T, ctx context.Context, bh *bridgeHarness) {
	t.Helper()
	bfs, err := bh.client.AdminOps(ctx, 1, AdminOpsReq{Op: "backfill_search", Maildir: bh.bobDir, Rebuild: true})
	if err != nil || bfs.Checked != 1 {
		t.Fatalf("AdminOps(backfill_search) = (%+v, %v)", bfs, err)
	}
}

func assertTarGzContains(t *testing.T, tgz *bytes.Buffer, wantSuffix string) {
	t.Helper()
	gr, err := gzip.NewReader(tgz)
	mustBridgeOK(t, "gzip.NewReader", err)
	defer func() { mustBridgeOK(t, "gzip.Close", gr.Close()) }()
	tr := tar.NewReader(gr)
	for {
		hdr, tErr := tr.Next()
		if errors.Is(tErr, io.EOF) {
			break
		}
		mustBridgeOK(t, "tar.Next", tErr)
		if strings.HasSuffix(hdr.Name, wantSuffix) {
			return
		}
	}
	t.Fatalf("backup tar.gz stream missing %s", wantSuffix)
}

func TestPublicFolderRemotePostEditMoveAndSubfolder(t *testing.T) {
	ctx := context.Background()
	bh := newBridgeHarness(t, 1)
	if err := bh.client.PublicFolderCallProvisionForTest(ctx, 1, "hermex.test"); err != nil {
		t.Fatalf("provision failed: %v", err)
	}
	pub := publicfolder.New(bridgePaths{root: bh.root})
	pub.SetBridge(NewPublicFolderBridge(bh.client))

	rootFID, err := pub.CreateFolder("hermex.test", "Announcements")
	mustBridgeOK(t, "CreateFolder", err)
	mustBridgeOK(t, "Grant owner", pub.Grant("hermex.test", rootFID, objectstore.PermissionChange{
		Op: objectstore.PermAdd, Username: "bob@hermex.test", Rights: mapi.RightsOwner,
	}))
	subFID, err := pub.CreateSubfolder("hermex.test", &rootFID, "Engineering")
	mustBridgeOK(t, "CreateSubfolder", err)
	mustBridgeOK(t, "RenameFolder", pub.RenameFolder("hermex.test", subFID, "Platform"))

	raw := base64.StdEncoding.EncodeToString([]byte("From: bob@hermex.test\r\nSubject: Hi\r\n\r\nBody\r\n"))
	appResp, err := bh.client.PublicFolderCall(ctx, 1, PublicFolderReq{
		Op: "append_post", Domain: "hermex.test", Caller: "bob@hermex.test", FID: rootFID, RawB64: raw,
	})
	mustBridgeOK(t, "append_post", err)
	metaResp, err := bh.client.PublicFolderCall(ctx, 1, PublicFolderReq{
		Op: "msg_meta", Domain: "hermex.test", Caller: "bob@hermex.test", FID: rootFID, UID: appResp.UID,
	})
	mustBridgeOK(t, "msg_meta", err)
	if metaResp.MessageClass != "IPM.Post" || metaResp.Creator != "bob@hermex.test" {
		t.Fatalf("msg_meta mismatch: %+v", metaResp)
	}
	editedRaw := base64.StdEncoding.EncodeToString([]byte("From: bob@hermex.test\r\nSubject: Hi2\r\n\r\nUpdated\r\n"))
	updResp, err := bh.client.PublicFolderCall(ctx, 1, PublicFolderReq{
		Op: "update_post", Domain: "hermex.test", Caller: "bob@hermex.test", FID: rootFID, UID: appResp.UID, RawB64: editedRaw,
	})
	mustBridgeOK(t, "update_post", err)
	mvResp, err := bh.client.PublicFolderCall(ctx, 1, PublicFolderReq{
		Op: "move_msg", Domain: "hermex.test", Caller: "bob@hermex.test", FID: rootFID, UID: updResp.UID, DestFID: subFID,
	})
	mustBridgeOK(t, "move_msg", err)
	if !mvResp.Exists || mvResp.UID == 0 {
		t.Fatalf("move_msg response unexpected: %+v", mvResp)
	}
}

func (c *Client) PublicFolderCallProvisionForTest(ctx context.Context, nodeID int, domain string) error {
	_, err := c.PublicFolderCall(ctx, nodeID, PublicFolderReq{Op: "provision", Domain: domain})
	return err
}

func TestAdminEDiscoverySearchItemAndArtifact(t *testing.T) {
	ctx := context.Background()
	bh := newBridgeHarness(t, 1)
	st, err := objectstore.Open(bh.bobDir)
	mustBridgeOK(t, "Open", err)
	msgInfo, err := st.AppendMessage(int64(mapi.PrivateFIDInbox),
		[]byte("From: alice@hermex.test\r\nTo: bob@hermex.test\r\nSubject: Remote Matter\r\n\r\nSecret project X\r\n"),
		time.Unix(1700000000, 0), 0)
	mustBridgeOK(t, "AppendMessage", err)
	mustBridgeOK(t, "Close", st.Close())

	sResp, err := bh.client.AdminEDiscoverySearch(ctx, 1, EDiscoverySearchReq{
		StorePath: bh.bobDir, Query: `subject:"Remote Matter"`, IncludeRecoverable: true, IncludeVersions: true,
	})
	mustBridgeOK(t, "AdminEDiscoverySearch", err)
	if len(sResp.Result.Items) != 1 || sResp.Result.Items[0].MessageID != msgInfo.ID {
		t.Fatalf("remote search items = %+v", sResp.Result.Items)
	}

	iResp, err := bh.client.AdminEDiscoveryItem(ctx, 1, EDiscoveryItemReq{StorePath: bh.bobDir, MessageID: msgInfo.ID})
	mustBridgeOK(t, "AdminEDiscoveryItem", err)
	raw, dErr := base64.StdEncoding.DecodeString(iResp.RawB64)
	mustBridgeOK(t, "DecodeString", dErr)
	if !strings.Contains(string(raw), "Secret project X") {
		t.Fatalf("unexpected raw item payload: %q", string(raw))
	}

	assertEDiscoveryArtifactStreamingAndTraversal(t, ctx, bh)
}

func assertEDiscoveryArtifactStreamingAndTraversal(t *testing.T, ctx context.Context, bh *bridgeHarness) {
	t.Helper()
	guid := "exp_12345678"
	artDir := filepath.Join(bh.root, "ediscovery", guid)
	mustBridgeOK(t, "MkdirAll", os.MkdirAll(artDir, 0o750))
	mustBridgeOK(t, "WriteFile", os.WriteFile(filepath.Join(artDir, "package.zip"), []byte("PK-TEST-ZIP"), 0o600))

	var buf bytes.Buffer
	mustBridgeOK(t, "StreamEDiscoveryArtifact", bh.client.StreamEDiscoveryArtifact(ctx, 1, guid, &buf))
	if buf.String() != "PK-TEST-ZIP" {
		t.Fatalf("artifact stream = %q, want PK-TEST-ZIP", buf.String())
	}
	var bad bytes.Buffer
	if tErr := bh.client.StreamEDiscoveryArtifact(ctx, 1, "../escape", &bad); tErr == nil {
		t.Fatal("expected traversal GUID to be rejected")
	}
}

func TestAdminContactDedupRemoteScanMergeUndo(t *testing.T) {
	bh := newBridgeHarness(t, 1)
	ctx := context.Background()
	st, err := objectstore.Open(bh.bobDir)
	mustBridgeOK(t, "Open", err)
	ids, err := st.GetNamedPropIDs(true, []mapi.PropertyName{mapi.NameEmail1Address})
	mustBridgeOK(t, "GetNamedPropIDs", err)
	emTag := mapi.MakeTag(ids[0], mapi.PtUnicode)
	id1, err := st.CreateMessage(int64(mapi.PrivateFIDContacts), &oxcmail.Message{Props: mapi.PropertyValues{
		{Tag: mapi.PrMessageClass, Value: "IPM.Contact"},
		{Tag: mapi.PrDisplayName, Value: "Ada Lovelace"},
		{Tag: emTag, Value: "ada@remote.test"},
	}})
	mustBridgeOK(t, "CreateMessage1", err)
	id2, err := st.CreateMessage(int64(mapi.PrivateFIDContacts), &oxcmail.Message{Props: mapi.PropertyValues{
		{Tag: mapi.PrMessageClass, Value: "IPM.Contact"},
		{Tag: mapi.PrDisplayName, Value: "Ada L."},
		{Tag: emTag, Value: "ada@remote.test"},
		{Tag: mapi.PrCompanyName, Value: "Remote Labs"},
	}})
	mustBridgeOK(t, "CreateMessage2", err)
	mustBridgeOK(t, "Close", st.Close())

	scanResp, err := bh.client.AdminContactDedup(ctx, 1, ContactDedupReq{StorePath: bh.bobDir, Action: "scan"})
	mustBridgeOK(t, "scan", err)
	if !strings.Contains(string(scanResp.ResultJSON), `"clusters":[{`) {
		t.Fatalf("expected duplicate cluster, got %s", scanResp.ResultJSON)
	}
	mergePay, err := json.Marshal(map[string]any{"primary_id": id1, "secondary_ids": []int64{id2}})
	mustBridgeOK(t, "marshal merge", err)
	mergeResp, err := bh.client.AdminContactDedup(ctx, 1, ContactDedupReq{StorePath: bh.bobDir, Action: "merge", PayloadJSON: mergePay})
	mustBridgeOK(t, "merge", err)
	if len(mergeResp.SnapshotJSON) == 0 {
		t.Fatal("expected undo snapshot")
	}
	if _, err := bh.client.AdminContactDedup(ctx, 1, ContactDedupReq{StorePath: bh.bobDir, Action: "undo", SnapshotJSON: mergeResp.SnapshotJSON}); err != nil {
		t.Fatalf("undo failed: %v", err)
	}
	if _, err := bh.client.AdminContactDedup(ctx, 1, ContactDedupReq{StorePath: filepath.Join(bh.root, "..", "escape"), Action: "scan"}); err == nil {
		t.Fatal("expected traversal store path to be rejected")
	}
}

func TestRoomKioskRemoteRPC(t *testing.T) {
	bh := newBridgeHarness(t, 1)
	ctx := context.Background()
	st, err := objectstore.Open(bh.bobDir)
	mustBridgeOK(t, "Open", err)
	mustBridgeOK(t, "Close", st.Close())

	cfg := directory.RoomKioskConfig{
		RoomEmail:       "bob@hermex.test",
		Slug:            "bob-room",
		KioskEnabled:    true,
		CheckinRequired: true,
	}
	bookResp, err := bh.client.RoomKiosk(ctx, 1, RoomKioskReq{
		Action:     "book_now",
		RoomEmail:  "bob@hermex.test",
		MaxMinutes: 60,
		BookNow:    roomkiosk.BookNowRequest{DurationMinutes: 30, Subject: "Remote Ad-hoc"},
	})
	mustBridgeOK(t, "book_now", err)
	if bookResp.BookNow == nil || bookResp.BookNow.ICalUID == "" {
		t.Fatalf("unexpected bookResp: %+v", bookResp)
	}
	stateResp, err := bh.client.RoomKiosk(ctx, 1, RoomKioskReq{
		Action:    "state",
		RoomEmail: "bob@hermex.test",
		RoomName:  "Bob Room",
		Config:    cfg,
		Policy:    directory.DefaultRoomKioskSettings(),
		Checkins: []directory.RoomMeetingCheckin{{
			RoomEmail:       "bob@hermex.test",
			ICalUID:         bookResp.BookNow.ICalUID,
			OccurrenceStart: bookResp.BookNow.Start.Unix(),
			Status:          directory.RoomCheckinStatusBookedNow,
		}},
	})
	mustBridgeOK(t, "state", err)
	if stateResp.State == nil || stateResp.State.Status != roomkiosk.StatusBusy {
		t.Fatalf("expected busy state after book_now, got %+v", stateResp.State)
	}
	endResp, err := bh.client.RoomKiosk(ctx, 1, RoomKioskReq{
		Action:          "end_early",
		RoomEmail:       "bob@hermex.test",
		ICalUID:         bookResp.BookNow.ICalUID,
		OccurrenceStart: bookResp.BookNow.Start,
	})
	mustBridgeOK(t, "end_early", err)
	if endResp.Release == nil || !endResp.Release.Released {
		t.Fatalf("expected released=true, got %+v", endResp.Release)
	}
	saResp, err := bh.client.AdminStore(ctx, 1, AdminStoreReq{Op: "storage_analytics", Maildir: bh.bobDir})
	mustBridgeOK(t, "storage_analytics", err)
	if saResp.StorageAnalytics == nil {
		t.Fatal("expected non-nil StorageAnalytics from remote pod")
	}
	restResp, err := bh.client.AdminStore(ctx, 1, AdminStoreReq{
		Op:            "import_restore_bundle",
		Maildir:       bh.bobDir,
		RestoreBundle: &objectstore.ItemRestoreBundle{Version: 1, Mode: objectstore.RestoreModeItems},
		RestoreOpts:   &objectstore.ItemRestoreOptions{DestinationMode: objectstore.RestoreDestRecoveryFolder, DestinationFolder: "BridgeTest"},
	})
	mustBridgeOK(t, "import_restore_bundle", err)
	if restResp.RestoreOutcome == nil || restResp.RestoreOutcome.DestinationFolder != "BridgeTest" {
		t.Fatalf("unexpected RestoreOutcome: %+v", restResp.RestoreOutcome)
	}
}

func TestValidStorePathFailsClosedWithoutAllowedRoots(t *testing.T) {
	h := &Handler{cfg: HandlerConfig{NodeID: 1}}
	if got, ok := h.validStorePath("/tmp/escape"); ok || got != "" {
		t.Fatalf("validStorePath allowed %q without configured roots", got)
	}
}
