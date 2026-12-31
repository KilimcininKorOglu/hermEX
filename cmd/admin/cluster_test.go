package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/admin"
	"hermex/internal/antispam"
	"hermex/internal/cluster"
	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
)

func TestCMDAdminClusterMaintenanceFanOutBackupAndMCPHooks(t *testing.T) {
	env := newCLITestEnv(t)
	pod1Cfg := *env.cfg
	pod1Data := t.TempDir()
	pod1Cfg.DataDir = pod1Data
	seedPod1Cfg := pod1Cfg
	pod1Cfg.DataPartitions = []string{env.cfg.DataDir}
	node1 := 1
	pod1Cfg.NodeID = &node1
	seedPod1Cfg.NodeID = &node1

	secret := "cmd-admin-cluster-secret-01234567"
	env.cfg.InternalPodSecret = secret
	pod1Cfg.InternalPodSecret = secret

	pod1Router := cluster.NewRouter(1, false, env.dir, env.dir, nil)
	pod1Router.SetDomainLookup(env.dir)
	pod1Handler := buildPodHandler(env.dir, &pod1Cfg, pod1Router, nil, nil)
	ts1 := httptest.NewServer(pod1Handler)
	t.Cleanup(ts1.Close)

	seedCLIClusterTopology(t, env, &seedPod1Cfg, ts1.URL)
	assertPod1HandlerRejectsUnsigned(t, ts1.URL)

	ctx := &cmdContext{dir: env.dir, cfg: env.cfg, db: env.db}
	initClusterContext(ctx, nil)
	t.Cleanup(func() { env.dir.SetClusterHooks(nil) })

	hooks := newOperatorHooks(env.dir, env.db, env.cfg, ctx.router, ctx.bridge)
	assertClusterProvisionAndSeed(t, env, hooks, pod1Data)
	assertClusterRemoteStoreAndQuarantine(t, ctx)
	assertClusterMaintFanOutAndBackup(t, ctx, hooks)
	assertClusterBayesRetrainCLI(t, env, ctx)
	assertClusterHealthAndDirectMoveCLI(t, env, ctx)
}

func seedCLIClusterTopology(t *testing.T, env *cliTestEnv, pod1Cfg *config.Config, ts1URL string) {
	t.Helper()
	if err := env.dir.UpsertServer(directory.Server{
		ID: 0, Name: "pod0", Hostname: "pod0.local", InternalHTTPURL: "http://127.0.0.1:1", Enabled: true, IsDefault: true,
	}); err != nil {
		t.Fatalf("UpsertServer 0: %v", err)
	}
	if err := env.dir.UpsertServer(directory.Server{
		ID: 1, Name: "pod1", Hostname: "pod1.local", InternalHTTPURL: ts1URL, Enabled: true,
	}); err != nil {
		t.Fatalf("UpsertServer 1: %v", err)
	}
	seedClusterDomainAndUser(t, env.dir, env.cfg, "clilocal.test", "alice@clilocal.test", 0)
	seedClusterDomainAndUser(t, env.dir, pod1Cfg, "cliremote.test", "bob@cliremote.test", 1)
}

func seedClusterDomainAndUser(t *testing.T, dir *directory.SQLDirectory, cfg *config.Config, dom, user string, node int) {
	t.Helper()
	domID, err := dir.CreateDomain(dom, cfg.HomedirFor(dom))
	if err != nil {
		t.Fatalf("CreateDomain %s: %v", dom, err)
	}
	if ok, uErr := dir.UpdateDomain(domID, directory.DomainUpdate{Homeserver: node}); uErr != nil || !ok {
		t.Fatalf("UpdateDomain %d: ok=%t err=%v", node, ok, uErr)
	}
	if _, err := dir.CreateUser(user, "StrongPass123!", cfg.MaildirFor(user)); err != nil {
		t.Fatalf("CreateUser %s: %v", user, err)
	}
}

func assertPod1HandlerRejectsUnsigned(t *testing.T, ts1URL string) {
	t.Helper()
	resp, err := http.Post(ts1URL+podbridge.PathAdminOps, "application/json", strings.NewReader(`{"op":"provision_all"}`))
	if err != nil {
		t.Fatalf("unsigned AdminOps POST: %v", err)
	}
	if cErr := resp.Body.Close(); cErr != nil {
		t.Fatalf("close body: %v", cErr)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unsigned AdminOps status = %d, want 403", resp.StatusCode)
	}
}

func assertClusterProvisionAndSeed(t *testing.T, env *cliTestEnv, hooks admin.OperatorHooks, pod1Data string) {
	t.Helper()
	uAlice := mustGetCLIUser(t, env.dir, "alice@clilocal.test")
	uBob := mustGetCLIUser(t, env.dir, "bob@cliremote.test")
	for _, md := range []string{uAlice.Maildir, uBob.Maildir} {
		if rmErr := os.RemoveAll(md); rmErr != nil {
			t.Fatalf("RemoveAll %s: %v", md, rmErr)
		}
	}
	n, err := hooks.ProvisionMailboxes()
	if err != nil || n != 2 {
		t.Fatalf("ProvisionMailboxes = (%d, %v), want (2, nil)", n, err)
	}
	if !strings.HasPrefix(uBob.Maildir, pod1Data) {
		t.Fatalf("bob maildir = %q, want under pod1Data %q", uBob.Maildir, pod1Data)
	}
	assertStoreDBExists(t, uAlice.Maildir, uBob.Maildir)
	appendSampleCLIMail(t, uAlice.Maildir, int64(mapi.PrivateFIDInbox), "From: a@clilocal.test\r\nSubject: local-budget\r\n\r\nquarterly planning doc\r\n")
	appendSampleCLIMail(t, uBob.Maildir, int64(mapi.PrivateFIDJunk), "From: spam@bad.test\r\nSubject: pod1-lottery\r\n\r\nclaim free lottery jackpot\r\n")
}

func mustGetCLIUser(t *testing.T, dir *directory.SQLDirectory, email string) directory.UserDetail {
	t.Helper()
	u, ok, err := dir.GetUser(email)
	if !ok || err != nil {
		t.Fatalf("GetUser %s: ok=%t err=%v", email, ok, err)
	}
	return u
}

func assertStoreDBExists(t *testing.T, maildirs ...string) {
	t.Helper()
	for _, md := range maildirs {
		if statErr := os.ErrNotExist; md != "" {
			if _, sErr := os.Stat(filepath.Join(md, "objects.sqlite3")); sErr != nil {
				t.Fatalf("store %s missing: %v", md, sErr)
			}
		} else {
			t.Fatalf("empty maildir: %v", statErr)
		}
	}
}

func appendSampleCLIMail(t *testing.T, maildir string, folderID int64, raw string) {
	t.Helper()
	st, err := objectstore.OpenExisting(maildir)
	if err != nil {
		t.Fatalf("OpenExisting %s: %v", maildir, err)
	}
	defer closeLogged(maildir, st)
	if _, aErr := st.AppendMessage(folderID, []byte(raw), time.Now().UTC(), 0); aErr != nil {
		t.Fatalf("AppendMessage: %v", aErr)
	}
}

func assertClusterRemoteStoreAndQuarantine(t *testing.T, ctx *cmdContext) {
	t.Helper()
	uBob, ok, err := ctx.dir.GetUser("bob@cliremote.test")
	if !ok || err != nil {
		t.Fatalf("GetUser bob: %t %v", ok, err)
	}
	ms := ctx.mailboxStore()
	if sErr := ms.SetOOFSettings(uBob.Maildir, objectstore.OOFSettings{Enabled: true, InternalReply: "CLI Remote OOF"}); sErr != nil {
		t.Fatalf("SetOOFSettings remote: %v", sErr)
	}
	got, gErr := ms.GetOOFSettings(uBob.Maildir)
	if gErr != nil || got.InternalReply != "CLI Remote OOF" {
		t.Fatalf("GetOOFSettings remote = (%+v, %v)", got, gErr)
	}
	qOut := captureStdoutWithContext(t, ctx, runUserQuarantine, "user-quarantine", "bob@cliremote.test")
	if !strings.Contains(qOut, "pod1-lottery") {
		t.Fatalf("remote user-quarantine output = %q, want pod1-lottery", qOut)
	}
}

func assertClusterMaintFanOutAndBackup(t *testing.T, ctx *cmdContext, hooks admin.OperatorHooks) {
	t.Helper()
	if out, err := hooks.CheckMailbox("all", false, false); err != nil || !strings.Contains(out, "0 finding(s)") {
		t.Fatalf("CheckMailbox(all) = (%q, %v)", out, err)
	}
	if out, err := hooks.BackfillPreviews("all"); err != nil || !strings.Contains(out, "filled") {
		t.Fatalf("BackfillPreviews(all) = (%q, %v)", out, err)
	}
	assertClusterSearchBackfill(t, hooks)
	if out, err := hooks.MoveMail("bob@cliremote.test", "junk", "inbox", []uint32{1}, false); err != nil || !strings.Contains(out, "1/1") {
		t.Fatalf("MoveMail remote = (%q, %v)", out, err)
	}
	backupDir := filepath.Join(t.TempDir(), "cluster-backup")
	bOut, bErr := hooks.BackupMail("all", backupDir)
	if bErr != nil || !strings.Contains(bOut, "backed up") {
		t.Fatalf("BackupMail(all) = (%q, %v)", bOut, bErr)
	}
	assertTarGzHasStoreDB(t, filepath.Join(backupDir, "pod-1.tar.gz"))
}

func assertClusterSearchBackfill(t *testing.T, hooks admin.OperatorHooks) {
	t.Helper()
	if out, err := hooks.BackfillSearch("all", false); err != nil || !strings.Contains(out, "indexed") {
		t.Fatalf("BackfillSearch(all, false) = (%q, %v)", out, err)
	}
	if out, err := hooks.BackfillSearch("all", true); err != nil || !strings.Contains(out, "indexed") {
		t.Fatalf("BackfillSearch(all, true) = (%q, %v)", out, err)
	}
}

func assertTarGzHasStoreDB(t *testing.T, archivePath string) {
	t.Helper()
	// #nosec G304 -- archivePath comes from test t.TempDir()
	f, err := os.Open(archivePath)
	if err != nil {
		t.Fatalf("open remote backup archive %s: %v", archivePath, err)
	}
	defer func() {
		if cErr := f.Close(); cErr != nil {
			t.Errorf("close archive: %v", cErr)
		}
	}()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	defer func() {
		if cErr := gz.Close(); cErr != nil {
			t.Errorf("close gzip: %v", cErr)
		}
	}()
	tr := tar.NewReader(gz)
	for {
		hdr, rErr := tr.Next()
		if rErr == io.EOF {
			t.Fatalf("archive %s did not contain objects.sqlite3", archivePath)
		}
		if rErr != nil {
			t.Fatalf("tar Next: %v", rErr)
		}
		if strings.HasSuffix(hdr.Name, "objects.sqlite3") {
			return
		}
	}
}

func assertClusterBayesRetrainCLI(t *testing.T, env *cliTestEnv, ctx *cmdContext) {
	t.Helper()
	uBob, ok, err := env.dir.GetUser("bob@cliremote.test")
	if !ok || err != nil {
		t.Fatalf("GetUser bob: %t %v", ok, err)
	}
	appendSampleCLIMail(t, uBob.Maildir, int64(mapi.PrivateFIDJunk), "From: s@bad.test\r\nSubject: free prize\r\n\r\nlottery jackpot free\r\n")
	nbox, nspam, nham, bErr := ctx.maint().retrainBayes(context.Background())
	if bErr != nil || nbox < 2 || nspam < 1 || nham < 1 {
		t.Fatalf("retrainBayes = (box=%d spam=%d ham=%d, err=%v), want >=2 boxes and spam/ham>=1", nbox, nspam, nham, bErr)
	}
	assertSavedBayesModelHasCounts(t, env.dir)
}

func assertSavedBayesModelHasCounts(t *testing.T, dir *directory.SQLDirectory) {
	t.Helper()
	raw, _, found, gErr := dir.GetAntispamArtifact(directory.AntispamArtifactBayesModel)
	if gErr != nil || !found {
		t.Fatalf("GetAntispamArtifact = (found=%t, err=%v)", found, gErr)
	}
	var merged antispam.BayesModel
	if jErr := json.Unmarshal(raw, &merged); jErr != nil {
		t.Fatalf("unmarshal bayes model: %v", jErr)
	}
	if merged.SpamMsgs < 1 || merged.HamMsgs < 1 {
		t.Fatalf("merged Bayes msgs = (spam=%d ham=%d), want both >=1", merged.SpamMsgs, merged.HamMsgs)
	}
}

func captureStdoutWithContext(t *testing.T, ctx *cmdContext, fn func(*cmdContext), args ...string) string {
	t.Helper()
	var buf bytes.Buffer
	prevStdout := stdout
	stdout = &reportWriter{w: &buf}
	defer func() {
		stdout = prevStdout
	}()
	clone := *ctx
	clone.args = args
	fn(&clone)
	if err := outputErr(); err != nil {
		t.Fatalf("output error for %v: %v", args, err)
	}
	return buf.String()
}

func assertClusterHealthAndDirectMoveCLI(t *testing.T, env *cliTestEnv, ctx *cmdContext) {
	t.Helper()
	hr, err := ctx.bridge.AdminHealth(context.Background(), 1)
	if err != nil || hr.NodeID != 1 {
		t.Fatalf("AdminHealth(1) = (%+v, %v)", hr, err)
	}
	uAlice := mustGetCLIUser(t, env.dir, "alice@clilocal.test")
	if deleted, dErr := env.dir.DeleteServer(1); dErr == nil || deleted {
		t.Fatalf("DeleteServer(1) = (%t, %v), want error while in use", deleted, dErr)
	}
	out := captureStdoutWithContext(t, ctx, runMoveMailbox, "move-mailbox", "alice@clilocal.test", "1", "--keep-source", "--direct")
	if !strings.Contains(out, "alice@clilocal.test") || !strings.Contains(out, "node 1") {
		t.Fatalf("move-mailbox output = %q", out)
	}
	uMoved := mustGetCLIUser(t, env.dir, uAlice.Username)
	if uMoved.Homeserver != 1 {
		t.Fatalf("alice homeserver = %d, want 1", uMoved.Homeserver)
	}
}
