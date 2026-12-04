package migrateops

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type mockIMAPMsg struct {
	uid   uint32
	flags string
	date  string
	raw   string
}

type mockIMAPServer struct {
	ln      net.Listener
	user    string
	pass    string
	folders []struct{ attrs, name string }
	msgs    map[string][]mockIMAPMsg
	onFetch func(uid uint32)
}

func startMockIMAPServer(t *testing.T, onFetch func(uint32)) (*mockIMAPServer, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &mockIMAPServer{
		ln:   ln,
		user: "mig@src.test",
		pass: "Secret123!",
		folders: []struct{ attrs, name string }{
			{`\HasNoChildren`, "INBOX"},
			{`\Sent`, "CustomSent"},
			{`\HasNoChildren`, "&APY-nemli/2026"},
		},
		msgs: map[string][]mockIMAPMsg{
			"INBOX": {
				{
					uid:   10,
					flags: `\Seen \Flagged`,
					date:  "01-Feb-2026 12:30:00 +0000",
					raw:   "From: a@src.test\r\nTo: mig@src.test\r\nSubject: IMAP Root Msg\r\nMessage-ID: <imap-root@src.test>\r\n\r\nHello\r\n",
				},
			},
			"CustomSent": {
				{
					uid:   20,
					flags: `\Seen`,
					date:  "02-Feb-2026 08:00:00 +0000",
					raw:   "From: mig@src.test\r\nTo: b@src.test\r\nSubject: Sent Copy\r\nMessage-ID: <imap-sent@src.test>\r\n\r\nSent\r\n",
				},
			},
			"&APY-nemli/2026": {
				{
					uid:   30,
					flags: "",
					date:  "03-Feb-2026 09:15:00 +0000",
					raw:   "From: c@src.test\r\nTo: mig@src.test\r\nSubject: UTF7 Folder\r\nMessage-ID: <imap-utf7@src.test>\r\n\r\nMerhaba\r\n",
				},
			},
		},
		onFetch: onFetch,
	}
	go srv.acceptLoop()
	t.Cleanup(func() {
		if cerr := ln.Close(); cerr != nil {
			t.Logf("close listener: %v", cerr)
		}
	})
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("unexpected addr type %T", ln.Addr())
	}
	return srv, tcpAddr.Port
}

func (m *mockIMAPServer) acceptLoop() {
	for {
		c, err := m.ln.Accept()
		if err != nil {
			return
		}
		go m.serveConn(c)
	}
}

func writeIMAPLine(w *bufio.Writer, s string) error {
	if _, err := w.WriteString(s + "\r\n"); err != nil {
		return err
	}
	return w.Flush()
}

func (m *mockIMAPServer) serveConn(c net.Conn) {
	defer func() {
		if err := c.Close(); err != nil {
			return
		}
	}()
	w := bufio.NewWriter(c)
	if err := writeIMAPLine(w, "* OK [CAPABILITY IMAP4rev1 AUTH=PLAIN] mock IMAP ready"); err != nil {
		return
	}
	sc := bufio.NewScanner(c)
	selected := ""
	authed := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		parts := strings.SplitN(line, " ", 3)
		if len(parts) < 2 {
			continue
		}
		tag, cmd := parts[0], strings.ToUpper(parts[1])
		rest := ""
		if len(parts) == 3 {
			rest = parts[2]
		}
		done, nextSel, nextAuth := m.handleIMAPCmd(w, tag, cmd, rest, selected, authed)
		selected, authed = nextSel, nextAuth
		if done {
			return
		}
	}
}

func replyLine(w *bufio.Writer, s string) {
	if err := writeIMAPLine(w, s); err != nil {
		return
	}
}

func replyRaw(w *bufio.Writer, s string) {
	if _, err := w.WriteString(s); err != nil {
		return
	}
	if err := w.Flush(); err != nil {
		return
	}
}

func (m *mockIMAPServer) handleIMAPCmd(w *bufio.Writer, tag, cmd, rest, selected string, authed bool) (bool, string, bool) {
	switch cmd {
	case "CAPABILITY", "LIST", "LOGOUT":
		return m.handleSimpleIMAPCmd(w, tag, cmd, selected, authed)
	case "LOGIN":
		if strings.Contains(rest, m.user) && strings.Contains(rest, m.pass) {
			replyLine(w, tag+" OK LOGIN completed")
			return false, selected, true
		}
		replyLine(w, tag+" NO invalid credentials")
	case "EXAMINE", "SELECT":
		replyLine(w, tag+" OK [READ-ONLY] EXAMINE completed")
		return false, strings.Trim(rest, `"`), authed
	case "UID":
		m.handleUIDCmd(w, tag, rest, selected)
	default:
		replyLine(w, tag+" BAD unsupported")
	}
	return false, selected, authed
}

func (m *mockIMAPServer) handleSimpleIMAPCmd(w *bufio.Writer, tag, cmd, selected string, authed bool) (bool, string, bool) {
	switch cmd {
	case "CAPABILITY":
		replyLine(w, "* CAPABILITY IMAP4rev1 AUTH=PLAIN")
		replyLine(w, tag+" OK CAPABILITY completed")
	case "LIST":
		if !authed {
			replyLine(w, tag+" BAD not authenticated")
			return false, selected, authed
		}
		for _, f := range m.folders {
			replyLine(w, fmt.Sprintf(`* LIST (%s) "/" "%s"`, f.attrs, f.name))
		}
		replyLine(w, tag+" OK LIST completed")
	case "LOGOUT":
		replyLine(w, "* BYE closing")
		replyLine(w, tag+" OK LOGOUT completed")
		return true, selected, authed
	}
	return false, selected, authed
}

func (m *mockIMAPServer) handleUIDCmd(w *bufio.Writer, tag, rest, selected string) {
	sub := strings.SplitN(rest, " ", 3)
	if len(sub) < 2 {
		replyLine(w, tag+" BAD bad UID cmd")
		return
	}
	items := m.msgs[selected]
	switch strings.ToUpper(sub[0]) {
	case "SEARCH":
		var uids []string
		for _, it := range items {
			uids = append(uids, strconv.FormatUint(uint64(it.uid), 10))
		}
		if len(uids) > 0 {
			replyLine(w, "* SEARCH "+strings.Join(uids, " "))
		} else {
			replyLine(w, "* SEARCH")
		}
		replyLine(w, tag+" OK SEARCH completed")
	case "FETCH":
		m.handleUIDFetch(w, tag, sub[1], rest, items)
	}
}

func (m *mockIMAPServer) handleUIDFetch(w *bufio.Writer, tag, uidSet, rest string, items []mockIMAPMsg) {
	want := map[uint32]bool{}
	for _, s := range strings.Split(uidSet, ",") {
		if u, err := strconv.ParseUint(strings.TrimSpace(s), 10, 32); err == nil {
			want[uint32(u)] = true
		}
	}
	hdrOnly := strings.Contains(strings.ToUpper(rest), "HEADER.FIELDS")
	for _, it := range items {
		if !want[it.uid] {
			continue
		}
		if m.onFetch != nil && !hdrOnly {
			m.onFetch(it.uid)
		}
		m.emitFetchResp(w, it, hdrOnly)
	}
	replyLine(w, tag+" OK FETCH completed")
}

func (m *mockIMAPServer) emitFetchResp(w *bufio.Writer, it mockIMAPMsg, hdrOnly bool) {
	if hdrOnly {
		hdrEnd := strings.Index(it.raw, "\r\n\r\n")
		hdr := it.raw[:hdrEnd+2]
		line := fmt.Sprintf(`* 1 FETCH (UID %d FLAGS (%s) INTERNALDATE "%s" BODY[HEADER.FIELDS (MESSAGE-ID)] {%d}`, it.uid, it.flags, it.date, len(hdr))
		replyRaw(w, line+"\r\n"+hdr+")\r\n")
		return
	}
	line := fmt.Sprintf(`* 1 FETCH (UID %d FLAGS (%s) INTERNALDATE "%s" BODY[] {%d}`, it.uid, it.flags, it.date, len(it.raw))
	replyRaw(w, line+"\r\n"+it.raw+")\r\n")
}

func openMigrateTestStore(t *testing.T) *objectstore.Store {
	t.Helper()
	st, err := objectstore.Open(filepath.Join(t.TempDir(), "migstore"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if cerr := st.Close(); cerr != nil {
			t.Fatalf("close store: %v", cerr)
		}
	})
	return st
}

func TestIMAPSyncSSRFRefusal(t *testing.T) {
	_, port := startMockIMAPServer(t, nil)
	dst := openMigrateTestStore(t)
	cfg := IMAPSyncConfig{
		Host:          "127.0.0.1",
		Port:          port,
		TLSMode:       "none",
		User:          "mig@src.test",
		Pass:          "Secret123!",
		AllowInternal: false,
	}
	if _, err := SyncIMAP(context.Background(), dst, cfg, nil); err == nil {
		t.Fatal("expected SSRF refusal for 127.0.0.1 when AllowInternal is false")
	}
	if ids, err := dst.ListMessageIDs(int64(mapi.PrivateFIDInbox)); err != nil || len(ids) != 0 {
		t.Fatalf("dst Inbox mutated on refused sync: %v %v", ids, err)
	}
}

func TestIMAPSyncDryRunFullAndIdempotentDedup(t *testing.T) {
	_, port := startMockIMAPServer(t, nil)
	dst := openMigrateTestStore(t)
	cfg := IMAPSyncConfig{
		Host: "127.0.0.1", Port: port, TLSMode: "none",
		User: "mig@src.test", Pass: "Secret123!", AllowInternal: true, DryRun: true,
	}
	assertIMAPDryRun(t, dst, cfg)

	cfg.DryRun = false
	var lastProgress directory.MigrationProgress
	res1, err := SyncIMAP(context.Background(), dst, cfg, func(p directory.MigrationProgress) {
		lastProgress = p
	})
	if err != nil || res1.CopiedItems != 3 || res1.FailedItems != 0 || lastProgress.FoldersDone != 3 {
		t.Fatalf("SyncIMAP #1 = %+v progress=%+v err=%v", res1, lastProgress, err)
	}
	verifySyncedMailboxContents(t, dst)

	res2, err := SyncIMAP(context.Background(), dst, cfg, nil)
	if err != nil || res2.CopiedItems != 0 || res2.SkippedItems != 3 {
		t.Fatalf("SyncIMAP #2 dedup = %+v err=%v", res2, err)
	}
}

func assertIMAPDryRun(t *testing.T, dst *objectstore.Store, cfg IMAPSyncConfig) {
	t.Helper()
	dry, err := SyncIMAP(context.Background(), dst, cfg, nil)
	if err != nil || dry.CopiedItems != 3 || dry.FoldersDone != 3 {
		t.Fatalf("DryRun = %+v err=%v", dry, err)
	}
	if ids, iErr := dst.ListMessageIDs(int64(mapi.PrivateFIDInbox)); iErr != nil || len(ids) != 0 {
		t.Fatalf("DryRun mutated dst Inbox: %v %v", ids, iErr)
	}
}

func verifySyncedMailboxContents(t *testing.T, dst *objectstore.Store) {
	t.Helper()
	inbox, err := dst.ListMessages(int64(mapi.PrivateFIDInbox))
	if err != nil || len(inbox) != 1 {
		t.Fatalf("Inbox messages = %+v err=%v", inbox, err)
	}
	if (inbox[0].Flags&objectstore.FlagSeen) == 0 || (inbox[0].Flags&objectstore.FlagFlagged) == 0 {
		t.Fatalf("Inbox flags = %#x, want Seen|Flagged", inbox[0].Flags)
	}
	sent, err := dst.ListMessages(int64(mapi.PrivateFIDSentItems))
	if err != nil || len(sent) != 1 {
		t.Fatalf("SentItems messages = %+v err=%v", sent, err)
	}
	verifySyncedUTF7Subfolder(t, dst)
}

func verifySyncedUTF7Subfolder(t *testing.T, dst *objectstore.Store) {
	t.Helper()
	utf7FID, ok, err := dst.ResolveFolderPath("önemli/2026")
	if err != nil || !ok {
		t.Fatalf("önemli/2026 missing: ok=%v err=%v", ok, err)
	}
	subMsgs, err := dst.ListMessages(utf7FID)
	if err != nil || len(subMsgs) != 1 {
		t.Fatalf("utf7 subfolder msgs = %+v err=%v", subMsgs, err)
	}
}

type fakeJobStore struct {
	mu           sync.Mutex
	job          directory.MigrationJob
	claimed      bool
	allowIntern  bool
	maildir      string
	finishedWith string
}

func (f *fakeJobStore) GetMigrationSettings() (directory.MigrationSettings, bool, error) {
	return directory.MigrationSettings{MaxUploadBytes: directory.DefaultMigrationMaxUploadBytes, MaxConcurrentJobs: 2, IMAPBatchSize: 2}, true, nil
}
func (f *fakeJobStore) GetFetchSettings() (directory.FetchSettings, bool, error) {
	return directory.FetchSettings{AllowInternalSources: f.allowIntern}, true, nil
}
func (f *fakeJobStore) GetUser(email string) (directory.UserDetail, bool, error) {
	return directory.UserDetail{Username: email, Maildir: f.maildir}, true, nil
}
func (f *fakeJobStore) ClaimNextMigrationJob() (directory.MigrationJob, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.claimed {
		return directory.MigrationJob{}, false, nil
	}
	f.claimed = true
	f.job.Status = directory.MigrationStatusRunning
	return f.job, true, nil
}
func (f *fakeJobStore) UpdateMigrationProgress(id int64, p directory.MigrationProgress) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.job.Progress = p
	return nil
}
func (f *fakeJobStore) FinishMigrationJob(id int64, status string, p directory.MigrationProgress, errSummary string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.job.Status = status
	f.job.Progress = p
	f.job.ErrorSummary = errSummary
	f.job.SourcePass = ""
	f.finishedWith = status
	return nil
}

func TestMigrationWorkerExecutionAndLiveCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	firstDone := make(chan struct{})
	var mgr *Manager
	var jobID int64 = 77
	_, port := startMockIMAPServer(t, func(uid uint32) {
		if uid == 10 {
			close(firstDone)
			time.Sleep(150 * time.Millisecond)
		}
	})
	maildir := filepath.Join(t.TempDir(), "workerstore")
	if st, err := objectstore.Open(maildir); err != nil {
		t.Fatalf("open store: %v", err)
	} else if cerr := st.Close(); cerr != nil {
		t.Fatalf("close store: %v", cerr)
	}
	fs := &fakeJobStore{
		allowIntern: true,
		maildir:     maildir,
		job: directory.MigrationJob{
			ID:          jobID,
			Kind:        directory.MigrationKindIMAPSync,
			TargetEmail: "alice@hermex.test",
			SourceHost:  "127.0.0.1",
			SourcePort:  port,
			SourceTLS:   "none",
			SourceUser:  "mig@src.test",
			SourcePass:  "Secret123!",
		},
	}
	mgr = NewManager(fs)
	go mgr.Run(ctx)

	select {
	case <-firstDone:
		mgr.Cancel(jobID)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for worker fetch")
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		fs.mu.Lock()
		st := fs.finishedWith
		sp := fs.job.SourcePass
		fs.mu.Unlock()
		if st != "" {
			if st != directory.MigrationStatusCancelled || sp != "" {
				t.Fatalf("status=%q sourcePass=%q, want cancelled and wiped", st, sp)
			}
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("worker did not finalize canceled job in time")
}
