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

type multiSearchEnv struct {
	client    *testClient
	alicePath string
}

func seedMultiSearchServer(t *testing.T) multiSearchEnv {
	t.Helper()
	alicePath := filepath.Join(t.TempDir(), "alice")
	bobPath := filepath.Join(t.TempDir(), "bob")
	stA, err := objectstore.Open(alicePath)
	mustNoErr(t, "open alice", err)
	inbox := int64(mapi.PrivateFIDInbox)
	projects, err := stA.CreateFolder(nil, "Projects")
	mustNoErr(t, "create Projects", err)
	alpha, err := stA.CreateFolder(&projects, "Alpha")
	mustNoErr(t, "create Alpha", err)
	deep, err := stA.CreateFolder(&alpha, "Deep")
	mustNoErr(t, "create Deep", err)
	other, err := stA.CreateFolder(nil, "Unrelated")
	mustNoErr(t, "create Unrelated", err)

	mustNoErr(t, "subscribe Alpha", stA.SetSubscribed(alpha, true))
	mustNoErr(t, "unsubscribe Deep", stA.SetSubscribed(deep, false))
	mustNoErr(t, "unsubscribe Other", stA.SetSubscribed(other, false))

	mustAppend(t, stA, inbox, "From: a@test\r\nSubject: Invoice one\r\n\r\nneedleword alpha\r\n", time.Unix(10, 0), 0)
	mustAppend(t, stA, projects, "From: a@test\r\nSubject: Plan root\r\n\r\nneedleword project\r\n", time.Unix(20, 0), 0)
	mustAppend(t, stA, alpha, "From: a@test\r\nSubject: Alpha note\r\n\r\nneedleword sub1\r\n", time.Unix(30, 0), objectstore.FlagSeen)
	mustAppend(t, stA, alpha, "From: a@test\r\nSubject: Alpha two\r\n\r\nneedleword sub2\r\n", time.Unix(31, 0), 0)
	mustAppend(t, stA, deep, "From: a@test\r\nSubject: Deep note\r\n\r\nneedleword deep\r\n", time.Unix(40, 0), 0)
	mustAppend(t, stA, other, "From: a@test\r\nSubject: Noise\r\n\r\ncompletely different\r\n", time.Unix(50, 0), 0)
	mustClose(t, stA)

	stB, err := objectstore.Open(bobPath)
	mustNoErr(t, "open bob", err)
	secretFID, err := stB.CreateFolder(nil, "Secret")
	mustNoErr(t, "create bob Secret", err)
	mustAppend(t, stB, inbox, "From: b@test\r\nSubject: Shared\r\n\r\nneedleword shared\r\n", time.Unix(60, 0), 0)
	mustAppend(t, stB, secretFID, "From: b@test\r\nSubject: Hidden\r\n\r\nneedleword secret\r\n", time.Unix(61, 0), 0)
	mustNoErr(t, "grant bob INBOX to alice", stB.ModifyPermissions(inbox, false, []objectstore.PermissionChange{
		{Op: objectstore.PermAdd, Username: "alice@hermex.test", Rights: mapi.FrightsVisible | mapi.FrightsReadAny},
	}))
	mustClose(t, stB)

	auth := directory.StaticAccounts{
		"alice@hermex.test": {Password: "secret", MailboxPath: alicePath},
		"bob@hermex.test":   {Password: "secret", MailboxPath: bobPath},
	}
	c := dialServer(t, &Server{Auth: auth, Accounts: auth, Hostname: "mail.test"})
	return multiSearchEnv{client: c, alicePath: alicePath}
}

func TestIMAPMultiSearchPersonalSubtreeAndMailboxes(t *testing.T) {
	c := seedMultiSearchServer(t).client
	c.mustOK("a1", "LOGIN alice@hermex.test secret")

	// Works in authenticated state without SELECT.
	pers := strings.Join(c.mustOK("e1", `ESEARCH IN (personal) TEXT "needleword"`), "\n")
	wantContains(t, "TAG correlator", pers, `TAG "e1"`)
	wantContains(t, "INBOX matched", pers, `MAILBOX "INBOX" UIDVALIDITY `)
	wantContains(t, "Projects matched", pers, `MAILBOX "Projects" UIDVALIDITY `)
	wantContains(t, "Alpha matched", pers, `MAILBOX "Projects/Alpha" UIDVALIDITY `)
	wantContains(t, "Deep matched", pers, `MAILBOX "Projects/Alpha/Deep" UIDVALIDITY `)
	wantContains(t, "UID keyword present", pers, ") UID ALL ")
	wantNotContains(t, "zero-match folder omitted", pers, "Unrelated")

	// subtree includes descendants; subtree-one includes only direct child.
	subAll := strings.Join(c.mustOK("e2", `ESEARCH IN (subtree "Projects") TEXT "needleword"`), "\n")
	wantContains(t, "subtree includes Deep", subAll, `MAILBOX "Projects/Alpha/Deep"`)
	subOne := strings.Join(c.mustOK("e3", `ESEARCH IN (subtree-one "Projects") TEXT "needleword"`), "\n")
	wantContains(t, "subtree-one includes Alpha", subOne, `MAILBOX "Projects/Alpha"`)
	wantNotContains(t, "subtree-one omits Deep", subOne, `Projects/Alpha/Deep`)

	// inboxes and subscribed filters.
	inboxes := strings.Join(c.mustOK("e4", `ESEARCH IN (inboxes) TEXT "needleword"`), "\n")
	wantContains(t, "inboxes includes INBOX", inboxes, `MAILBOX "INBOX"`)
	sub := strings.Join(c.mustOK("e5", `ESEARCH IN (subscribed) TEXT "needleword"`), "\n")
	wantContains(t, "subscribed includes Alpha", sub, `MAILBOX "Projects/Alpha"`)
	wantNotContains(t, "subscribed omits Deep", sub, `Projects/Alpha/Deep`)

	// Selecting Unrelated must not be disrupted by ESEARCH IN (mailboxes ...).
	c.mustOK("s1", "SELECT Unrelated")
	mboxes := strings.Join(c.mustOK("e6", `ESEARCH IN (mailboxes ("INBOX" "Projects/Alpha")) TEXT "needleword"`), "\n")
	wantContains(t, "mailboxes INBOX", mboxes, `MAILBOX "INBOX"`)
	wantContains(t, "mailboxes Alpha", mboxes, `MAILBOX "Projects/Alpha"`)
	checkUn := strings.Join(c.mustOK("f1", "FETCH 1 (ENVELOPE)"), "\n")
	wantContains(t, "selected mailbox unchanged", checkUn, "Noise")
}

func TestIMAPMultiSearchReturnOptionsAndPartial(t *testing.T) {
	c := seedMultiSearchServer(t).client
	c.mustOK("a1", "LOGIN alice@hermex.test secret")

	res := strings.Join(c.mustOK("e1", `ESEARCH IN (mailboxes "Projects/Alpha") RETURN (MIN MAX COUNT PARTIAL -1:-1) ALL`), "\n")
	wantContains(t, "MIN 1", res, "MIN 1")
	wantContains(t, "MAX 2", res, "MAX 2")
	wantContains(t, "COUNT 2", res, "COUNT 2")
	wantContains(t, "PARTIAL -1:-1 2", res, "PARTIAL (-1:-1 2)")

	// Out-of-range rolling window must not error (RFC 7377 §2).
	c.mustOK("e2", `ESEARCH IN (personal) ALL 100:200`)

	// SAVE only allowed when selected is the sole source (RFC 7377 §2.2).
	c.mustOK("s1", "SELECT Projects/Alpha")
	if bad := c.do("e3", `ESEARCH IN (personal) RETURN (SAVE) ALL`); bad.status != "BAD" {
		t.Errorf("SAVE with personal = %+v, want BAD", bad)
	}
	okSave := strings.Join(c.mustOK("e4", `ESEARCH IN (selected) RETURN (COUNT SAVE) UNSEEN`), "\n")
	wantContains(t, "selected SAVE count", okSave, "COUNT 1")
	fSaved := strings.Join(c.mustOK("f1", "UID FETCH $ (UID)"), "\n")
	wantContains(t, "saved UID 2", fSaved, "UID 2")
}

func TestIMAPMultiSearchAuthStateACLAndHostileInputs(t *testing.T) {
	env := seedMultiSearchServer(t)
	c := env.client
	alicePath := env.alicePath
	c.mustOK("a1", "LOGIN alice@hermex.test secret")

	// Auth state without IN or with IN (selected) returns BAD (RFC 7377 §2.2).
	if bad := c.do("e1", "ESEARCH ALL"); bad.status != "BAD" {
		t.Errorf("ESEARCH default selected in auth state = %+v, want BAD", bad)
	}
	if bad := c.do("e2", "ESEARCH IN (selected) ALL"); bad.status != "BAD" {
		t.Errorf("ESEARCH IN (selected) in auth state = %+v, want BAD", bad)
	}
	if bad := c.do("e3", "ESEARCH IN (selected-delayed) ALL"); bad.status != "BAD" {
		t.Errorf("ESEARCH IN (selected-delayed) = %+v, want BAD", bad)
	}

	// Wildcard characters in mailboxes list are never expanded.
	wc := c.mustOK("e4", `ESEARCH IN (mailboxes "Projects/*") TEXT "needleword"`)
	if len(wc) != 0 {
		t.Errorf("wildcard in mailboxes expanded unexpectedly: %v", wc)
	}

	// Inaccessible Other Users mailbox is silently ignored without leaking existence.
	aclRes := strings.Join(c.mustOK("e5", `ESEARCH IN (mailboxes ("Other Users/bob@hermex.test/INBOX" "Other Users/bob@hermex.test/Secret")) TEXT "needleword"`), "\n")
	wantContains(t, "readable shared INBOX matched", aclRes, `Other Users/bob@hermex.test/INBOX`)
	wantNotContains(t, "unreadable Secret omitted", aclRes, "Secret")

	// Server-side mailbox count limit returns NO [LIMIT] (RFC 7377 §2.4).
	stA, err := objectstore.Open(alicePath)
	mustNoErr(t, "reopen alice", err)
	for i := range 505 {
		if _, cerr := stA.CreateFolder(nil, fmt.Sprintf("Bulk_%03d", i)); cerr != nil {
			t.Fatal(cerr)
		}
	}
	mustClose(t, stA)
	lim := c.do("e6", "ESEARCH IN (personal) ALL")
	if lim.status != "NO" || !strings.Contains(lim.tagged, "[LIMIT]") {
		t.Errorf("ESEARCH over mailbox limit = %+v, want NO [LIMIT]", lim)
	}
}
