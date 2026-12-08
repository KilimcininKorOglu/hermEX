package imap

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type archiveAccounts struct {
	directory.StaticAccounts
	archives map[string]directory.ArchiveInfo
}

func (a archiveAccounts) GetArchiveInfo(user string) (directory.ArchiveInfo, bool, error) {
	info, ok := a.archives[strings.ToLower(user)]
	return info, ok, nil
}

func (a archiveAccounts) ResolveArchiveByGUID(guid string) (directory.ArchiveInfo, bool, error) {
	for _, info := range a.archives {
		if strings.EqualFold(info.GUID, guid) {
			return info, true, nil
		}
	}
	return directory.ArchiveInfo{}, false, nil
}

func startArchiveIMAPServer(t *testing.T, enabled bool, quotaKB int64) (addr, primDir, archDir string) {
	t.Helper()
	root := t.TempDir()
	primDir = filepath.Join(root, "alice")
	archDir = filepath.Join(root, "alice-archive")
	emptyMailbox(t, primDir)
	if enabled {
		emptyMailbox(t, archDir)
	}
	accts := archiveAccounts{
		StaticAccounts: directory.StaticAccounts{
			"alice@mail.test": {MailboxPath: primDir, Password: "secret"},
			"bob@mail.test":   {MailboxPath: filepath.Join(root, "bob"), Password: "secret"},
		},
		archives: map[string]directory.ArchiveInfo{
			"alice@mail.test": {
				Username:    "alice@mail.test",
				Enabled:     enabled,
				GUID:        "11111111-2222-3333-4444-555555555555",
				DisplayName: "Online Archive - alice@mail.test",
				Maildir:     archDir,
				QuotaKB:     quotaKB,
			},
			"bob@mail.test": {
				Username:    "bob@mail.test",
				Enabled:     true,
				GUID:        "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
				DisplayName: "Online Archive - bob@mail.test",
				Maildir:     filepath.Join(root, "bob-archive"),
				QuotaKB:     1024,
			},
		},
	}
	ln := serveOn(t, &Server{Auth: accts, Accounts: accts, Hostname: "mail.test"})
	return ln.Addr().String(), primDir, archDir
}

func appendMsgViaIMAP(t *testing.T, c *testClient, mailbox, body string) {
	t.Helper()
	if status := c.appendMsg("app", fmt.Sprintf("%q", mailbox), body); status != "OK" {
		t.Fatalf("APPEND %q status = %s, want OK", mailbox, status)
	}
}

func TestIMAPArchiveDisabledHiddenAndRefused(t *testing.T) {
	addr, _, _ := startArchiveIMAPServer(t, false, 1024)
	c := dialLogin(t, addr, "alice@mail.test", "secret")

	nsLines := c.mustOK("ns", "NAMESPACE")
	if hasLine(nsLines, archiveNamespacePrefix) {
		t.Fatalf("disabled archive appeared in NAMESPACE: %v", nsLines)
	}
	listLines := c.mustOK("ls", `LIST "" "*"`)
	if hasLine(listLines, archiveNamespaceRoot) {
		t.Fatalf("disabled archive appeared in LIST: %v", listLines)
	}
	wantStatus(t, "SELECT disabled archive", c, "s1", `SELECT "Online Archive/INBOX"`, "NO")
	wantStatus(t, "CREATE disabled archive", c, "c1", `CREATE "Online Archive/Work"`, "NO")
	wantStatus(t, "STATUS disabled archive", c, "st1", `STATUS "Online Archive/INBOX" (MESSAGES)`, "NO")
}

func TestIMAPArchiveNamespaceListFoldersAndCrossStoreCopyMove(t *testing.T) {
	addr, primDir, archDir := startArchiveIMAPServer(t, true, 10240)
	c := dialLogin(t, addr, "alice@mail.test", "secret")

	wantLine(t, "NAMESPACE archive", c.mustOK("ns", "NAMESPACE"), `("Online Archive/" "/")`)
	listLines := c.mustOK("ls", `LIST "" "*"`)
	wantLine(t, "LIST archive root", listLines, `"Online Archive"`)
	wantLine(t, "LIST archive inbox", listLines, `"Online Archive/INBOX"`)

	// Folder lifecycle inside Online Archive namespace.
	c.mustOK("cr", `CREATE "Online Archive/Projects"`)
	wantStatus(t, "CREATE cross-namespace INBOX duplicate", c, "cr2", `CREATE "Online Archive/INBOX"`, "NO")
	c.mustOK("rn", `RENAME "Online Archive/Projects" "Online Archive/Projects2"`)
	wantStatus(t, "RENAME cross-namespace denied", c, "rn2", `RENAME "Online Archive/Projects2" "Projects2"`, "NO")
	c.mustOK("dl", `DELETE "Online Archive/Projects2"`)

	// Seed a primary message and copy/move to Online Archive, then restore one back.
	msg := "From: alice@mail.test\r\nSubject: Archive Copy Subject\r\n\r\nArchived content\r\n"
	appendMsgViaIMAP(t, c, "INBOX", msg)
	c.mustOK("sel", "SELECT INBOX")
	c.mustOK("cp", `COPY 1 "Online Archive/INBOX"`)
	c.mustOK("mv", `MOVE 1 "Online Archive/INBOX"`)

	if cnt := mailboxMsgCount(t, primDir, int64(mapi.PrivateFIDInbox)); cnt != 0 {
		t.Fatalf("primary Inbox count after MOVE = %d, want 0", cnt)
	}
	if cnt := mailboxMsgCount(t, archDir, int64(mapi.PrivateFIDInbox)); cnt != 2 {
		t.Fatalf("archive Inbox count after COPY+MOVE = %d, want 2", cnt)
	}

	// STATUS, GETQUOTAROOT, SELECT, and restore back to primary Inbox.
	wantLine(t, "STATUS archive", c.mustOK("st", `STATUS "Online Archive/INBOX" (MESSAGES)`), "MESSAGES 2")
	wantLine(t, "GETQUOTAROOT archive", c.mustOK("qr", `GETQUOTAROOT "Online Archive/INBOX"`), `QUOTAROOT "Online Archive/INBOX" "Online Archive"`)
	c.mustOK("selA", `SELECT "Online Archive/INBOX"`)
	c.mustOK("rest", `MOVE 1 INBOX`)
	if cnt := mailboxMsgCount(t, archDir, int64(mapi.PrivateFIDInbox)); cnt != 1 {
		t.Fatalf("archive count after restore = %d, want 1", cnt)
	}
	if cnt := mailboxMsgCount(t, primDir, int64(mapi.PrivateFIDInbox)); cnt != 1 {
		t.Fatalf("primary count after restore = %d, want 1", cnt)
	}
}

func TestIMAPArchiveQuotaEnforcement(t *testing.T) {
	addr, primDir, archDir := startArchiveIMAPServer(t, true, 1)
	c := dialLogin(t, addr, "alice@mail.test", "secret")

	oversize := fmt.Sprintf("From: alice@mail.test\r\nSubject: Big\r\n\r\n%s\r\n", strings.Repeat("Z", 2048))
	appendMsgViaIMAP(t, c, "INBOX", oversize)
	c.mustOK("sel", "SELECT INBOX")

	// COPY/MOVE into 1 KiB archive must fail with NO [OVERQUOTA].
	if r := c.do("c1", `COPY 1 "Online Archive/INBOX"`); r.status != "NO" || !strings.Contains(r.tagged, "[OVERQUOTA]") {
		t.Fatalf("COPY over quota response = %+v, want NO [OVERQUOTA]", r)
	}
	if r := c.do("m1", `MOVE 1 "Online Archive/INBOX"`); r.status != "NO" || !strings.Contains(r.tagged, "[OVERQUOTA]") {
		t.Fatalf("MOVE over quota response = %+v, want NO [OVERQUOTA]", r)
	}
	if cnt := mailboxMsgCount(t, archDir, int64(mapi.PrivateFIDInbox)); cnt != 0 {
		t.Fatalf("archive count after quota refusal = %d, want 0", cnt)
	}
	if cnt := mailboxMsgCount(t, primDir, int64(mapi.PrivateFIDInbox)); cnt != 1 {
		t.Fatalf("primary count after quota refusal = %d, want 1", cnt)
	}

	// Direct APPEND into over-quota archive also fails with NO [OVERQUOTA].
	mustSend(t, c.conn, "a1 APPEND \"Online Archive/INBOX\" {%d}\r\n", len(oversize))
	if cont := c.line(); !strings.HasPrefix(cont, "+") {
		t.Fatalf("APPEND continuation = %q, want '+'", cont)
	}
	mustSend(t, c.conn, "%s\r\n", oversize)
	if r := c.collect("a1"); r.status != "NO" || !strings.Contains(r.tagged, "[OVERQUOTA]") {
		t.Fatalf("APPEND over quota response = %+v, want NO [OVERQUOTA]", r)
	}
}

func mailboxMsgCount(t *testing.T, dir string, fid int64) int {
	t.Helper()
	st, err := objectstore.OpenExisting(dir)
	if err != nil {
		t.Fatalf("OpenExisting(%s): %v", dir, err)
	}
	defer mustClose(t, st)
	msgs, err := st.ListMessages(fid)
	if err != nil {
		t.Fatalf("ListMessages: %v", err)
	}
	return len(msgs)
}
