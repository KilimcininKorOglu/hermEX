package imap

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type testScopedAccounts struct {
	accounts directory.StaticAccounts
	scoped   map[string][]directory.SharedMailbox
}

func (a testScopedAccounts) Authenticate(username, password string) (string, bool) {
	return a.accounts.Authenticate(username, password)
}

func (a testScopedAccounts) Privileges(user string) (directory.ServicePrivileges, bool) {
	return a.accounts.Privileges(user)
}

func (a testScopedAccounts) ScopedMailboxes(caller string) ([]directory.SharedMailbox, error) {
	return a.scoped[strings.ToLower(caller)], nil
}

func seedAliceDelegateBox(t *testing.T, aliceDir string, allowPrivate bool) {
	t.Helper()
	aliceSt, err := objectstore.Open(aliceDir)
	if err != nil {
		t.Fatal(err)
	}
	normalRaw := []byte("From: ext@test\r\nSubject: Normal Alice Mail\r\n\r\nNormal body\r\n")
	if _, err := aliceSt.AppendMessage(int64(mapi.PrivateFIDInbox), normalRaw, time.Now(), 0); err != nil {
		t.Fatal(err)
	}
	privRaw := []byte("From: ext@test\r\nSubject: Secret Salary\r\nSensitivity: Private\r\n\r\nConfidential\r\n")
	privInfo, err := aliceSt.AppendMessage(int64(mapi.PrivateFIDInbox), privRaw, time.Now(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := aliceSt.SetMessageProperties(privInfo.ID, mapi.PropertyValues{{Tag: mapi.PrSensitivity, Value: int32(2)}}); err != nil {
		t.Fatal(err)
	}
	grantUser(t, aliceSt, int64(mapi.PrivateFIDInbox), "bob@local.test", mapi.FrightsVisible|mapi.FrightsReadAny)
	grantUser(t, aliceSt, int64(mapi.PrivateFIDCalendar), "bob@local.test", mapi.FrightsVisible|mapi.FrightsReadAny)
	if err := aliceSt.SetDelegates([]string{"bob@local.test"}); err != nil {
		t.Fatal(err)
	}
	if err := aliceSt.SetDelegateSettings(objectstore.DelegateSettings{
		DeliverMeetingRequests: objectstore.DeliverDelegatesAndMe,
		Flags:                  map[string]objectstore.DelegateFlags{"bob@local.test": {ViewPrivateItems: allowPrivate}},
	}); err != nil {
		t.Fatal(err)
	}
	mustClose(t, aliceSt)
}

func seedTeamSharedBox(t *testing.T, teamDir string) {
	t.Helper()
	teamSt, err := objectstore.Open(teamDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := teamSt.SetStoreOwners([]string{"bob@local.test"}); err != nil {
		t.Fatal(err)
	}
	teamRaw := []byte("From: boss@test\r\nSubject: Team Brief\r\n\r\nShared mailbox notice\r\n")
	if _, err := teamSt.AppendMessage(int64(mapi.PrivateFIDInbox), teamRaw, time.Now(), 0); err != nil {
		t.Fatal(err)
	}
	mustClose(t, teamSt)
}

func seedOtherUsersSetup(t *testing.T, allowPrivateAlice bool) (addr string) {
	t.Helper()
	root := t.TempDir()
	aliceDir := filepath.Join(root, "alice")
	bobDir := filepath.Join(root, "bob")
	teamDir := filepath.Join(root, "team")
	charlieDir := filepath.Join(root, "charlie")
	emptyMailbox(t, bobDir)
	emptyMailbox(t, charlieDir)
	seedAliceDelegateBox(t, aliceDir, allowPrivateAlice)
	seedTeamSharedBox(t, teamDir)

	dir := testScopedAccounts{
		accounts: directory.StaticAccounts{
			"alice@local.test":   {Password: "pw", MailboxPath: aliceDir},
			"bob@local.test":     {Password: "pw", MailboxPath: bobDir},
			"charlie@local.test": {Password: "pw", MailboxPath: charlieDir},
		},
		scoped: map[string][]directory.SharedMailbox{
			"bob@local.test": {
				{Address: "alice@local.test", StorePath: aliceDir},
				{Address: "team@local.test", StorePath: teamDir},
			},
			"charlie@local.test": {
				{Address: "alice@local.test", StorePath: aliceDir},
				{Address: "team@local.test", StorePath: teamDir},
			},
		},
	}
	ln := serveOn(t, &Server{Auth: dir, Hostname: "mail.test"})
	return ln.Addr().String()
}

func TestIMAPOtherUsersNamespacePrivacyAndPermissions(t *testing.T) {
	addr := seedOtherUsersSetup(t, false)
	bob := dialLogin(t, addr, "bob@local.test", "pw")

	ns := strings.Join(bob.mustOK("n1", "NAMESPACE"), "\n")
	wantContains(t, "Other Users NAMESPACE", ns, `(("Other Users/" "/"))`)

	list := strings.Join(bob.mustOK("l1", `LIST "" "Other Users/*"`), "\n")
	wantContains(t, "Other Users alice INBOX", list, `"Other Users/alice@local.test/INBOX"`)
	wantContains(t, "Other Users team INBOX", list, `"Other Users/team@local.test/INBOX"`)
	// Only mail folders are exposed; Calendar must not appear; personal SPECIAL-USE must not leak.
	wantNotContains(t, "Calendar excluded", list, "Calendar")
	wantNotContains(t, "no Sent special-use on shared", list, `\Sent`)

	// Delegate without DelegateCanViewPrivate must NOT see PrSensitivity=2 message.
	stAlice := strings.Join(bob.mustOK("s1", `STATUS "Other Users/alice@local.test/INBOX" (MESSAGES)`), "\n")
	wantContains(t, "private item hidden in STATUS", stAlice, "MESSAGES 1")

	selTag := bob.taggedLine("s2", `SELECT "Other Users/alice@local.test/INBOX"`)
	wantContains(t, "read-only delegate", selTag, "[READ-ONLY]")
	stAfterSel := strings.Join(bob.mustOK("s2s", `STATUS "Other Users/alice@local.test/INBOX" (MESSAGES)`), "\n")
	wantContains(t, "private item count stays 1", stAfterSel, "MESSAGES 1")

	// Read-only delegate cannot STORE or APPEND.
	if roStore := bob.do("s3", `STORE 1 +FLAGS (\Seen)`); roStore.status != "NO" {
		t.Errorf("STORE on read-only delegate = %+v, want NO", roStore)
	}
	body := bob.mustOK("s4", "FETCH 1 (BODY[TEXT])")
	if hasLine(body, `\Seen`) {
		t.Errorf("read-only delegate fetch must not add \\Seen: %v", body)
	}

	// Owner rights on team@ enable APPEND, STORE, CREATE with [MAILBOXID], MYRIGHTS.
	bob.mustOK("s5", `CREATE "Other Users/team@local.test/Projects"`)
	teamMsg := "From: bob@local.test\r\nSubject: Shared Upload\r\n\r\nHello team\r\n"
	mustSend(bob.t, bob.conn, "a1 APPEND \"Other Users/team@local.test/Projects\" {%d}\r\n", len(teamMsg))
	if cont := bob.line(); !strings.HasPrefix(cont, "+") {
		t.Fatalf("shared APPEND continuation = %q, want +", cont)
	}
	mustSend(bob.t, bob.conn, "%s\r\n", teamMsg)
	if appRes := bob.collectTagged("a1"); !strings.Contains(appRes, "[APPENDUID ") {
		t.Errorf("shared APPEND = %q, want APPENDUID", appRes)
	}

	mr := strings.Join(bob.mustOK("m1", `MYRIGHTS "Other Users/team@local.test/INBOX"`), "\n")
	wantContains(t, "MYRIGHTS on shared team", mr, "MYRIGHTS")

	// Unauthorized user charlie MUST see NIL Other Users namespace and cannot open alice's or team's inbox.
	charlie := dialLogin(t, addr, "charlie@local.test", "pw")
	cns := strings.Join(charlie.mustOK("cn1", "NAMESPACE"), "\n")
	wantContains(t, "unauthorized charlie Other Users NIL", cns, `NIL (("Public Folders/" "/"))`)
	if noSel := charlie.do("cs1", `SELECT "Other Users/alice@local.test/INBOX"`); noSel.status != "NO" {
		t.Errorf("charlie unauthorized SELECT = %+v, want NO", noSel)
	}
}

func TestIMAPOtherUsersPrivateVisibleWhenAllowed(t *testing.T) {
	addr := seedOtherUsersSetup(t, true)
	bob := dialLogin(t, addr, "bob@local.test", "pw")

	sel := strings.Join(bob.mustOK("s1", fmt.Sprintf(`SELECT "%s"`, "Other Users/alice@local.test/INBOX")), "\n")
	wantContains(t, "private item visible when DelegateCanViewPrivate", sel, "2 EXISTS")
}
