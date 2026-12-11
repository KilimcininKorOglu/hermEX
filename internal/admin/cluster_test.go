package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/antispam"
	"hermex/internal/cluster"
	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
	"hermex/internal/publicfolder"
	"hermex/internal/ruleconv"
)

type adminClusterDir struct {
	*fakeDir
	artifacts map[string][]byte
	routes    map[string]struct {
		dir string
		hs  int
	}
}

func (d *adminClusterDir) ResolveRoute(addr string) (string, int, bool) {
	r, ok := d.routes[strings.ToLower(strings.TrimSpace(addr))]
	return r.dir, r.hs, ok
}

func (d *adminClusterDir) HomeserverForMaildir(maildir string) (int, bool, error) {
	for _, r := range d.routes {
		if r.dir == maildir {
			return r.hs, true, nil
		}
	}
	return 0, false, nil
}

func (d *adminClusterDir) MaildirsByHomeserver(nodeID int) ([]string, error) {
	var out []string
	for _, r := range d.routes {
		if r.hs == nodeID {
			out = append(out, r.dir)
		}
	}
	return out, nil
}

func (d *adminClusterDir) CountActiveMailboxesOtherHomeserver(nodeID int) (int64, error) {
	var n int64
	for _, r := range d.routes {
		if r.hs != nodeID {
			n++
		}
	}
	return n, nil
}

func (d *adminClusterDir) Authenticate(u, p string) (string, bool) {
	return d.fakeDir.Authenticate(u, p)
}
func (d *adminClusterDir) MayImpersonate(string, string) (bool, error) { return false, nil }
func (d *adminClusterDir) SameScope(string, string) (bool, error)      { return true, nil }

func (d *adminClusterDir) Resolve(addr string) (string, bool) {
	r, ok := d.routes[strings.ToLower(strings.TrimSpace(addr))]
	return r.dir, ok
}

func (d *adminClusterDir) GetAntispamArtifact(kind string) ([]byte, directory.AntispamArtifactMeta, bool, error) {
	body, ok := d.artifacts[kind]
	if !ok {
		return nil, directory.AntispamArtifactMeta{}, false, nil
	}
	return append([]byte(nil), body...), directory.AntispamArtifactMeta{Kind: kind, Version: 1}, true, nil
}

func (d *adminClusterDir) SaveAntispamArtifact(kind string, body []byte, updatedAt int64) (directory.AntispamArtifactMeta, error) {
	if d.artifacts == nil {
		d.artifacts = map[string][]byte{}
	}
	d.artifacts[kind] = append([]byte(nil), body...)
	return directory.AntispamArtifactMeta{Kind: kind, Version: 1, UpdatedAt: updatedAt}, nil
}

type adminPodPaths struct {
	root string
}

func (p adminPodPaths) MailboxRoots() []string { return []string{filepath.Join(p.root, "users")} }
func (p adminPodPaths) HomedirFor(domain string) string {
	return filepath.Join(p.root, "domain", domain)
}

func seedAdminMail(t *testing.T, maildir string, folderID int64, raw string) {
	t.Helper()
	if err := os.MkdirAll(maildir, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", maildir, err)
	}
	st, err := objectstore.Open(maildir)
	if err != nil {
		t.Fatalf("open store %s: %v", maildir, err)
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			t.Fatalf("close store: %v", cErr)
		}
	}()
	if _, err := st.AppendMessage(folderID, []byte(raw), time.Now().UTC(), 0); err != nil {
		t.Fatalf("AppendMessage: %v", err)
	}
}

type adminClusterEnv struct {
	srv       *Server
	ts0       *httptest.Server
	ts1       *httptest.Server
	dir       *adminClusterDir
	localDir  string
	remoteDir string
}

func newAdminClusterTestEnv(t *testing.T, secret []byte) adminClusterEnv {
	t.Helper()
	pod0Root := t.TempDir()
	pod1Root := t.TempDir()
	localDir := filepath.Join(pod0Root, "users", "hermex.test", "alice")
	remoteDir := filepath.Join(pod1Root, "users", "hermex.test", "bob")
	seedAdminMail(t, localDir, int64(mapi.PrivateFIDInbox), "From: a@hermex.test\r\nSubject: local ham quarterly report\r\n\r\nquarterly planning document attached\r\n")
	seedAdminMail(t, remoteDir, int64(mapi.PrivateFIDJunk), "From: spammer@bad.test\r\nSubject: cheap lottery jackpot\r\n\r\nclick free lottery prize jackpot now\r\n")

	baseFake := &fakeDir{
		authOK: true,
		uid:    1,
		roles:  []directory.AdminRole{{Role: directory.AdminSystem}},
		domains: []directory.DomainInfo{
			{ID: 1, Name: "hermex.test"},
		},
		users: []directory.UserInfo{
			{ID: 1, Username: "alice@hermex.test", DomainID: 1, Homeserver: 0},
			{ID: 2, Username: "bob@hermex.test", DomainID: 1, Homeserver: 1},
		},
		knownUsers: map[string]directory.UserDetail{
			"alice@hermex.test": {ID: 1, Username: "alice@hermex.test", DomainID: 1, Maildir: localDir, Homeserver: 0},
			"bob@hermex.test":   {ID: 2, Username: "bob@hermex.test", DomainID: 1, Maildir: remoteDir, Homeserver: 1},
		},
	}
	dir := &adminClusterDir{
		fakeDir: baseFake,
		routes: map[string]struct {
			dir string
			hs  int
		}{
			"alice@hermex.test": {dir: localDir, hs: 0},
			"bob@hermex.test":   {dir: remoteDir, hs: 1},
		},
	}

	pod1Srv := NewServer(dir, fakePaths{root: pod1Root}, []byte("pod1-secret"))
	pod1Srv.SetNodeID(1)
	pod1Handler := podbridge.NewHandler(podbridge.HandlerConfig{
		Accounts: dir,
		Paths:    adminPodPaths{root: pod1Root},
		Pub:      publicfolder.New(fakePaths{root: pod1Root}),
		Secret:   secret,
		NodeID:   1,
	})
	pod1Srv.SetClusterHandler(pod1Handler)
	pod1TS := httptest.NewServer(pod1Srv.Handler())
	t.Cleanup(pod1TS.Close)

	pod0Srv := NewServer(dir, fakePaths{root: pod0Root}, []byte("pod0-secret"))
	pod0Srv.SetNodeID(0)
	dir.servers = []directory.Server{
		{ID: 0, Name: "pod0", InternalHTTPURL: "http://127.0.0.1:1", Enabled: true, IsDefault: true},
		{ID: 1, Name: "pod1", InternalHTTPURL: pod1TS.URL, Enabled: true},
	}
	router := cluster.NewRouter(0, false, dir, dir, nil)
	bridge := podbridge.NewClient(router, secret, nil)
	pod0Srv.SetBridge(bridge)
	pod0Srv.SetClusterHandler(podbridge.NewHandler(podbridge.HandlerConfig{
		Accounts: dir,
		Router:   router,
		Paths:    adminPodPaths{root: pod0Root},
		Pub:      publicfolder.New(fakePaths{root: pod0Root}),
		Secret:   secret,
		NodeID:   0,
	}))
	pod0TS := httptest.NewServer(pod0Srv.Handler())
	t.Cleanup(pod0TS.Close)
	return adminClusterEnv{
		srv: pod0Srv, ts0: pod0TS, ts1: pod1TS, dir: dir, localDir: localDir, remoteDir: remoteDir,
	}
}

// TestAdminPodBridgeMountAuthAndStore verifies /_internal/cluster/pod/ rejects unsigned/forged callers with 403 and ClusterMailboxStore routes remote mailbox ops.
func TestAdminPodBridgeMountAuthAndStore(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	env := newAdminClusterTestEnv(t, secret)
	assertPodBridgeUnauthorizedRejected(t, env.ts0.URL, env.ts1.URL, env.remoteDir)
	assertRemoteStoreRoundTrip(t, env.srv, env.remoteDir)
}

func assertPodBridgeUnauthorizedRejected(t *testing.T, url0, url1, remoteDir string) {
	t.Helper()
	for _, base := range []string{url0, url1} {
		unsignedResp, err := http.Post(base+podbridge.PathAdminStore, "application/json", strings.NewReader(`{"op":"get_oof","maildir":"`+remoteDir+`"}`))
		if err != nil {
			t.Fatalf("unsigned POST %s: %v", base, err)
		}
		closeBody(t, unsignedResp.Body)
		if unsignedResp.StatusCode != http.StatusForbidden {
			t.Fatalf("unsigned podbridge status on %s = %d, want 403", base, unsignedResp.StatusCode)
		}
	}
	wrongDir := &adminClusterDir{fakeDir: &fakeDir{servers: []directory.Server{{ID: 1, InternalHTTPURL: url1, Enabled: true}}}}
	wrongBridge := podbridge.NewClient(cluster.NewRouter(0, false, wrongDir, wrongDir, nil), []byte("wrong-secret-0123456789abcdef012"), nil)
	if _, wErr := wrongBridge.AdminStore(context.Background(), 1, podbridge.AdminStoreReq{Op: "get_oof", Maildir: remoteDir}); wErr == nil {
		t.Fatal("forged secret AdminStore succeeded, want error")
	}
}

func assertRemoteStoreRoundTrip(t *testing.T, srv *Server, remoteDir string) {
	t.Helper()
	wantOOF := objectstore.OOFSettings{Enabled: true, InternalReply: "On pod 1 PTO"}
	if err := srv.store.SetOOFSettings(remoteDir, wantOOF); err != nil {
		t.Fatalf("SetOOFSettings remote: %v", err)
	}
	gotOOF, err := srv.store.GetOOFSettings(remoteDir)
	if err != nil || gotOOF.InternalReply != wantOOF.InternalReply {
		t.Fatalf("GetOOFSettings remote = (%+v, %v), want %q", gotOOF, err, wantOOF.InternalReply)
	}
	if err := srv.store.SetQuota(remoteDir, objectstore.QuotaLimits{StorageKB: 2048}); err != nil {
		t.Fatalf("SetQuota remote: %v", err)
	}
	q, _, qErr := srv.store.GetQuota(remoteDir)
	if qErr != nil || q.StorageKB != 2048 {
		t.Fatalf("GetQuota remote = (%+v, %v), want 2048KB", q, qErr)
	}
	assertRemoteRuleConvRoundTrip(t, srv, remoteDir)
}

func assertRemoteRuleConvRoundTrip(t *testing.T, srv *Server, remoteDir string) {
	t.Helper()
	s2r, err := srv.store.ConvertSieveToRules(remoteDir, ruleconv.MailboxSieveToRulesReq{
		Script:             `require ["fileinto"]; if header :contains "Subject" "Urgent" { fileinto "Inbox"; stop; }`,
		Mode:               ruleconv.ApplyModeReplace,
		SyncWebmailFilters: true,
	})
	if err != nil || !s2r.Applied || s2r.RuleCount != 1 {
		t.Fatalf("remote ConvertSieveToRules = (%+v, %v)", s2r, err)
	}
	r2s, err := srv.store.ConvertRulesToSieve(remoteDir, ruleconv.MailboxRulesToSieveReq{
		ScriptName: "podconv",
		DryRun:     true,
		OwnerAddrs: []string{"bob@hermex.test"},
	})
	if err != nil || !strings.Contains(r2s.Script, "Urgent") {
		t.Fatalf("remote ConvertRulesToSieve = (%+v, %v)", r2s, err)
	}
	_, strictErr := srv.store.ConvertSieveToRules(remoteDir, ruleconv.MailboxSieveToRulesReq{
		Script: `require ["reject"]; reject "No thanks";`,
		DryRun: true,
		Strict: true,
	})
	if !errors.Is(strictErr, ruleconv.ErrStrictConversion) {
		t.Fatalf("remote strict error = %v, want ErrStrictConversion", strictErr)
	}
}

// TestAdminRemoteQuarantineExportImportAndBayesMerge verifies remote quarantine UI, archive import/export streaming, and cluster Bayes token merge.
func TestAdminRemoteQuarantineExportImportAndBayesMerge(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	env := newAdminClusterTestEnv(t, secret)
	session, csrf := loginCookies(t, env.ts0)
	assertRemoteQuarantineFlow(t, env.ts0, session, csrf)
	assertRemoteArchiveImportExport(t, env.ts0, session, csrf)
	assertClusterBayesMerge(t, env.srv, env.dir)
}

func assertRemoteQuarantineFlow(t *testing.T, ts0 *httptest.Server, session, csrf string) {
	t.Helper()
	qPage := wantBody(t, authedGET(t, ts0, "/admin/ui/users/bob@hermex.test/quarantine", session), http.StatusOK, "remote quarantine")
	if !strings.Contains(qPage, "cheap lottery jackpot") {
		t.Fatalf("remote quarantine page missing pod 1 Junk subject:\n%s", qPage)
	}
	relResp := htmxPOST(t, ts0, "/admin/ui/users/bob@hermex.test/quarantine/release", session, csrf, url.Values{"uid": {"1"}})
	relBody := wantBody(t, relResp, http.StatusOK, "remote quarantine release")
	if strings.Contains(relBody, "cheap lottery jackpot") {
		t.Fatalf("released message still present in remote quarantine:\n%s", relBody)
	}
}

func assertRemoteArchiveImportExport(t *testing.T, ts0 *httptest.Server, session, csrf string) {
	t.Helper()
	body, ctype := buildMultipartMBOX(t, "bob@hermex.test", "From import@remote.test Mon Jan 01 00:00:00 2024\r\nFrom: import@remote.test\r\nSubject: RemoteStreamSeed\r\n\r\nstreamed body\r\n")
	impReq := newRequest(t, http.MethodPost, ts0.URL+"/admin/migrations/import-mbox", &body)
	impReq.Header.Set("Content-Type", ctype)
	addAdminCookies(impReq, session, csrf)
	impResp, err := noRedirectClient().Do(impReq)
	if err != nil {
		t.Fatalf("import POST: %v", err)
	}
	impRaw := wantBody(t, impResp, http.StatusOK, "remote import-mbox")
	var impOut struct {
		Stats podbridge.ArchiveImportStats `json:"stats"`
	}
	if jErr := json.Unmarshal([]byte(impRaw), &impOut); jErr != nil || impOut.Stats.Copied != 1 {
		t.Fatalf("remote import stats = %s (err=%v), want copied=1", impRaw, jErr)
	}
	expBody := wantBody(t, authedGET(t, ts0, "/admin/users/bob@hermex.test/export-mbox", session), http.StatusOK, "remote export-mbox")
	if !strings.Contains(expBody, "RemoteStreamSeed") {
		t.Fatalf("remote mbox export missing imported message:\n%s", expBody)
	}
}

func buildMultipartMBOX(t *testing.T, email, content string) (bytes.Buffer, string) {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	if err := mw.WriteField("email", email); err != nil {
		t.Fatalf("WriteField: %v", err)
	}
	fw, err := mw.CreateFormFile("file", "seed.mbox")
	if err != nil {
		t.Fatalf("CreateFormFile: %v", err)
	}
	if _, err := io.WriteString(fw, content); err != nil {
		t.Fatalf("write mbox: %v", err)
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("close multipart: %v", err)
	}
	return body, mw.FormDataContentType()
}

func assertClusterBayesMerge(t *testing.T, srv *Server, dir *adminClusterDir) {
	t.Helper()
	seedAdminMail(t, dir.routes["bob@hermex.test"].dir, int64(mapi.PrivateFIDJunk), "From: bad@bad.test\r\nSubject: jackpot prize\r\n\r\nclaim lottery jackpot\r\n")
	summary, bErr := srv.performBayesRetrain()
	if bErr != nil {
		t.Fatalf("performBayesRetrain: %v", bErr)
	}
	if !strings.Contains(summary, "2") {
		t.Fatalf("cluster retrain summary = %q, want 2 mailboxes trained", summary)
	}
	modelBytes := dir.artifacts[directory.AntispamArtifactBayesModel]
	var merged antispam.BayesModel
	if err := json.Unmarshal(modelBytes, &merged); err != nil {
		t.Fatalf("decode saved bayes artifact: %v", err)
	}
	if merged.HamMsgs < 1 || merged.SpamMsgs < 1 {
		t.Fatalf("merged Bayes counts = (spam=%d ham=%d), want both >= 1 from pods 0 & 1", merged.SpamMsgs, merged.HamMsgs)
	}
}

func addAdminCookies(req *http.Request, session, csrf string) {
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	req.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrf})
	req.Header.Set("X-CSRF-Token", csrf)
}
