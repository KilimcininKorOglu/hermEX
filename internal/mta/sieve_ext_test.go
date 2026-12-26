package mta

import (
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func seedMailboxIDTestStore(t *testing.T) (string, int64) {
	t.Helper()
	mb := t.TempDir()
	st, err := objectstore.Open(mb)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	fid, err := st.CreateFolder(nil, "Projects")
	if err != nil {
		t.Fatalf("create folder: %v", err)
	}
	objID := st.MailboxObjectID(fid)
	if rErr := st.RenameFolder(fid, nil, "RenamedProjects"); rErr != nil {
		t.Fatalf("rename folder: %v", rErr)
	}
	script := `
require ["fileinto", "mailboxid", "enotify", "fcc"];
fileinto :mailboxid "` + objID + `" "Fallback";
notify :fcc "Sent" :importance "1" :message "Project mail" "push:mobile1";
`
	if saved, sErr := st.PutSieveScript("main", script, 16, 65536); sErr != nil || saved.Name != "main" {
		t.Fatalf("put script: saved=%+v err=%v", saved, sErr)
	}
	if aErr := st.SetActiveSieveScript("main"); aErr != nil {
		t.Fatalf("activate script: %v", aErr)
	}
	if cErr := st.Close(); cErr != nil {
		t.Fatalf("close store: %v", cErr)
	}
	return mb, fid
}

func assertMailboxIDDeliveryResult(t *testing.T, mb string, fid int64) {
	t.Helper()
	reopen, oErr := objectstore.OpenExisting(mb)
	if oErr != nil {
		t.Fatalf("reopen: %v", oErr)
	}
	t.Cleanup(func() {
		if cerr := reopen.Close(); cerr != nil {
			t.Errorf("close reopen: %v", cerr)
		}
	})
	msgs, lErr := reopen.ListMessages(fid)
	if lErr != nil || len(msgs) != 1 {
		t.Fatalf("expected 1 message in renamed folder %d, got (%d, %v)", fid, len(msgs), lErr)
	}
	inboxMsgs, iErr := reopen.ListMessages(int64(mapi.PrivateFIDInbox))
	if iErr != nil || len(inboxMsgs) != 0 {
		t.Fatalf("expected 0 messages in Inbox after mailboxid fileinto, got (%d, %v)", len(inboxMsgs), iErr)
	}
}

func TestSieveMailboxIDAndPushNotifyIntegration(t *testing.T) {
	mb, fid := seedMailboxIDTestStore(t)
	var pushedTarget, pushedMsg string
	prev := OnSievePushNotify
	OnSievePushNotify = func(_, target, _, msg, _ string, _ time.Time) {
		pushedTarget = target
		pushedMsg = msg
	}
	t.Cleanup(func() { OnSievePushNotify = prev })

	acc := directory.StaticAccounts{"alice@one.test": {MailboxPath: mb}}
	raw := []byte("From: bob@two.test\r\nTo: alice@one.test\r\nSubject: Plan\r\nMessage-ID: <sieve-ext@two.test>\r\n\r\nhi\r\n")
	unresolved, derr := Deliver(acc, "bob@two.test", []string{"alice@one.test"}, raw, time.Now().UTC())
	if derr != nil || len(unresolved) != 0 {
		t.Fatalf("Deliver = (%v, %v)", unresolved, derr)
	}
	if pushedTarget != "mobile1" || pushedMsg != "Project mail" {
		t.Fatalf("push = (%q, %q), want (mobile1, Project mail)", pushedTarget, pushedMsg)
	}
	assertMailboxIDDeliveryResult(t, mb, fid)
}
