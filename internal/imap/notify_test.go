package imap

import (
	"bufio"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type fakeNotifyWaker struct {
	mu      sync.Mutex
	waiters map[string][]chan struct{}
}

func newFakeNotifyWaker() *fakeNotifyWaker {
	return &fakeNotifyWaker{waiters: make(map[string][]chan struct{})}
}

func (f *fakeNotifyWaker) Register(dir string) (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	f.mu.Lock()
	f.waiters[dir] = append(f.waiters[dir], ch)
	f.mu.Unlock()
	return ch, func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		list := f.waiters[dir]
		for i, c := range list {
			if c == ch {
				f.waiters[dir] = append(list[:i], list[i+1:]...)
				break
			}
		}
	}
}

func (f *fakeNotifyWaker) fireAll() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, list := range f.waiters {
		for _, ch := range list {
			select {
			case ch <- struct{}{}:
			default:
			}
		}
	}
}

type notifyTestEnv struct {
	c1        *testClient
	c2        *testClient
	alicePath string
	waker     *fakeNotifyWaker
}

func startNotifyTestServer(t *testing.T) notifyTestEnv {
	t.Helper()
	alicePath := filepath.Join(t.TempDir(), "alice")
	st, err := objectstore.Open(alicePath)
	mustNoErr(t, "open alice", err)
	inbox := int64(mapi.PrivateFIDInbox)
	work, err := st.CreateFolder(nil, "Work")
	mustNoErr(t, "create Work", err)
	mustAppend(t, st, inbox, "From: a@test\r\nSubject: InitInbox\r\n\r\nbody1\r\n", time.Unix(1, 0), 0)
	mustAppend(t, st, work, "From: a@test\r\nSubject: InitWork\r\n\r\nbody2\r\n", time.Unix(2, 0), 0)
	mustClose(t, st)

	waker := newFakeNotifyWaker()
	auth := directory.StaticAccounts{
		"alice@hermex.test": {Password: "secret", MailboxPath: alicePath},
		"bob@hermex.test":   {Password: "secret", MailboxPath: t.TempDir()},
	}
	srv := &Server{Auth: auth, Accounts: auth, Hostname: "mail.test", waker: waker}
	ln := serveOn(t, srv)

	dial := func() *testClient {
		conn, derr := net.Dial("tcp", ln.Addr().String())
		mustNoErr(t, "dial", derr)
		t.Cleanup(func() { mustClose(t, conn) })
		cl := &testClient{t: t, conn: conn, br: bufio.NewReader(conn)}
		cl.expectUntagged("OK", "greeting")
		return cl
	}
	return notifyTestEnv{c1: dial(), c2: dial(), alicePath: alicePath, waker: waker}
}

func readUntilContains(t *testing.T, c *testClient, needle string) string {
	t.Helper()
	mustNoErr(t, "set deadline", c.conn.SetReadDeadline(time.Now().Add(3*time.Second)))
	defer func() { mustNoErr(t, "clear deadline", c.conn.SetReadDeadline(time.Time{})) }()
	var lines []string
	for {
		line := c.line()
		lines = append(lines, line)
		if strings.Contains(line, needle) {
			return strings.Join(lines, "\n")
		}
	}
}

func TestIMAPNotifySetStatusAndMultiFolderPush(t *testing.T) {
	env := startNotifyTestServer(t)
	c1, c2, alicePath, waker := env.c1, env.c2, env.alicePath, env.waker
	c1.mustOK("a1", "LOGIN alice@hermex.test secret")
	c2.mustOK("b1", "LOGIN alice@hermex.test secret")

	set := c1.do("a2", "NOTIFY SET STATUS (personal (MessageNew MessageExpunge FlagChange))")
	if set.status != "OK" {
		t.Fatalf("NOTIFY SET STATUS = %+v, want OK", set)
	}
	initLines := strings.Join(set.untagged, "\n")
	wantContains(t, "initial Work STATUS", initLines, `* STATUS "Work" (`)
	wantContains(t, "initial STATUS MESSAGES", initLines, "MESSAGES ")
	wantContains(t, "initial STATUS UIDNEXT", initLines, "UIDNEXT ")
	wantContains(t, "initial STATUS UIDVALIDITY", initLines, "UIDVALIDITY ")
	wantContains(t, "initial STATUS HIGHESTMODSEQ", initLines, "HIGHESTMODSEQ ")

	// Push arrives between commands (no IDLE required) for a non-selected mailbox.
	st, err := objectstore.Open(alicePath)
	mustNoErr(t, "reopen alice", err)
	work, ok, err := st.ResolveFolderPath("Work")
	mustNoErr(t, "resolve Work", err)
	if !ok {
		t.Fatal("Work folder missing")
	}
	mustAppend(t, st, work, "From: a@test\r\nSubject: NewWork\r\n\r\nhello work\r\n", time.Unix(3, 0), 0)
	mustClose(t, st)
	waker.fireAll()

	got := readUntilContains(t, c1, `STATUS "Work"`)
	wantContains(t, "Work MESSAGES 2", got, "MESSAGES 2")

	// With NOTIFY active, IDLE works even in authenticated (unselected) state.
	mustSend(t, c1.conn, "a3 IDLE\r\n")
	wantPrefix(t, "IDLE continuation in auth state", c1.line(), "+")
	appendRawIMAP(c2, "b2", "Work", "", "From: a@test\r\nSubject: IdleWork\r\n\r\nhello idle\r\n")
	waker.fireAll()
	idlePush := readUntilContains(t, c1, `STATUS "Work"`)
	wantContains(t, "IDLE Work MESSAGES 3", idlePush, "MESSAGES 3")
	mustSend(t, c1.conn, "DONE\r\n")
	if r := c1.collect("a3"); r.status != "OK" {
		t.Fatalf("IDLE end = %+v, want OK", r)
	}

	c1.mustOK("a4", "NOTIFY NONE")
}

func TestIMAPNotifySelectedFetchAndSelectedDelayed(t *testing.T) {
	env := startNotifyTestServer(t)
	c1, c2, waker := env.c1, env.c2, env.waker
	c1.mustOK("a1", "LOGIN alice@hermex.test secret")
	c2.mustOK("b1", "LOGIN alice@hermex.test secret")
	c1.mustOK("a2", "SELECT INBOX")
	c2.mustOK("b2", "SELECT INBOX")

	c1.mustOK("a3", "NOTIFY SET (selected (MessageNew (UID FLAGS BODY.PEEK[HEADER.FIELDS (SUBJECT)]) MessageExpunge FlagChange))")

	appendRawIMAP(c2, "b3", "INBOX", "", "From: a@test\r\nSubject: PushSubject\r\n\r\npush body\r\n")
	waker.fireAll()
	pushNew := readUntilContains(t, c1, "PushSubject")
	wantContains(t, "EXISTS emitted", pushNew, "2 EXISTS")
	wantContains(t, "FETCH emitted with UID", pushNew, "FETCH (UID 2")

	// Flag change in another session emits unsolicited FETCH.
	c2.mustOK("b4", "UID STORE 2 +FLAGS.SILENT (\\Flagged)")
	waker.fireAll()
	pushFlag := readUntilContains(t, c1, `\Flagged`)
	wantContains(t, "FlagChange FETCH", pushFlag, "FETCH (UID 2")

	// Switch to SELECTED-DELAYED: expunge waits for NOOP.
	c1.mustOK("a4", "NOTIFY SET (selected-delayed (MessageNew MessageExpunge FlagChange))")
	c2.mustOK("b5", "UID STORE 1 +FLAGS.SILENT (\\Deleted)")
	c2.mustOK("b6", "UID EXPUNGE 1")
	waker.fireAll()
	time.Sleep(150 * time.Millisecond)

	noop := c1.do("a5", "NOOP")
	if noop.status != "OK" || !strings.Contains(strings.Join(noop.untagged, "\n"), "EXPUNGE") {
		t.Errorf("SELECTED-DELAYED expunge on NOOP = %+v, want untagged EXPUNGE", noop)
	}
}

func TestIMAPNotifyMailboxNameSubscriptionAndMetadata(t *testing.T) {
	env := startNotifyTestServer(t)
	c1, c2, waker := env.c1, env.c2, env.waker
	c1.mustOK("a1", "LOGIN alice@hermex.test secret")
	c2.mustOK("b1", "LOGIN alice@hermex.test secret")

	c1.mustOK("a2", "NOTIFY SET (personal (MailboxName SubscriptionChange MailboxMetadataChange))")

	// Self-mutation suppression: c1 creates and subscribes; c2 creates/renames/deletes/sets metadata.
	c1.mustOK("a3", "CREATE SelfBox")
	c2.mustOK("b2", "CREATE OtherBox")
	waker.fireAll()
	gotCreate := readUntilContains(t, c1, `"OtherBox"`)
	wantNotContains(t, "self CREATE suppressed", gotCreate, "SelfBox")

	c2.mustOK("b3", "RENAME OtherBox RenamedBox")
	waker.fireAll()
	gotRename := readUntilContains(t, c1, "OLDNAME")
	wantContains(t, "rename new name", gotRename, `"RenamedBox"`)
	wantContains(t, "rename old name", gotRename, `("OLDNAME" ("OtherBox"))`)

	// Newly created folders start subscribed; toggle off then on to verify SubscriptionChange.
	c2.mustOK("b4u", "UNSUBSCRIBE RenamedBox")
	waker.fireAll()
	gotUnsub := readUntilContains(t, c1, `"RenamedBox"`)
	wantNotContains(t, "unsubscribed folder", gotUnsub, `\Subscribed`)

	c2.mustOK("b4", "SUBSCRIBE RenamedBox")
	waker.fireAll()
	gotSub := readUntilContains(t, c1, `\Subscribed`)
	wantContains(t, "subscribed folder", gotSub, `"RenamedBox"`)

	c2.mustOK("b5", `SETMETADATA RenamedBox ("/private/comment" "hello")`)
	waker.fireAll()
	gotMeta := readUntilContains(t, c1, "METADATA")
	wantContains(t, "metadata mailbox", gotMeta, `"RenamedBox"`)
	wantContains(t, "metadata entry", gotMeta, `"/private/comment"`)

	c2.mustOK("b6", "DELETE RenamedBox")
	waker.fireAll()
	gotDel := readUntilContains(t, c1, `\NonExistent`)
	wantContains(t, "deleted mailbox", gotDel, `"RenamedBox"`)
}

func TestIMAPNotifyValidationBadEventNoAccessAndOverflow(t *testing.T) {
	env := startNotifyTestServer(t)
	c1, alicePath := env.c1, env.alicePath
	c1.mustOK("a1", "LOGIN alice@hermex.test secret")

	// Unsupported event MUST return NO [BADEVENT (...)] (RFC 5465 §3.1).
	badEv := c1.do("n1", "NOTIFY SET (personal (AnnotationChange))")
	if badEv.status != "NO" || !strings.Contains(badEv.tagged, "[BADEVENT (") {
		t.Errorf("AnnotationChange = %+v, want NO [BADEVENT (...)]", badEv)
	}

	// Pairing and selector rules (RFC 5465 §5, §6.1, §8).
	for _, cmd := range []string{
		"NOTIFY SET (personal (MessageNew))",
		"NOTIFY SET (personal (FlagChange))",
		"NOTIFY SET (selected (MessageNew MessageExpunge)) (selected-delayed (MessageNew MessageExpunge))",
		"NOTIFY SET (selected (MailboxName))",
		"NOTIFY SET (personal (MessageNew (UID) MessageExpunge))",
	} {
		if r := c1.do("nBad", cmd); r.status != "BAD" {
			t.Errorf("%q = %+v, want BAD", cmd, r)
		}
	}

	// Overflow protection returns NO [NOTIFICATIONOVERFLOW] (RFC 5465 §5.8).
	st, err := objectstore.Open(alicePath)
	mustNoErr(t, "reopen alice", err)
	for i := range 270 {
		if _, cerr := st.CreateFolder(nil, fmt.Sprintf("Ov_%03d", i)); cerr != nil {
			t.Fatal(cerr)
		}
	}
	mustClose(t, st)
	ov := c1.do("nOv", "NOTIFY SET (personal (MessageNew MessageExpunge))")
	if ov.status != "NO" || !strings.Contains(ov.tagged, "[NOTIFICATIONOVERFLOW]") {
		t.Errorf("overflow NOTIFY = %+v, want NO [NOTIFICATIONOVERFLOW]", ov)
	}
}
