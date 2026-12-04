package mta

import (
	"path/filepath"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func seedSnoozedRoot(t *testing.T, mboxPath string) {
	t.Helper()
	st, err := objectstore.Open(mboxPath)
	if err != nil {
		t.Fatal(err)
	}
	rootRaw := []byte("From: bob@ext.test\r\nTo: alice@test\r\nMessage-ID: <root@ext.test>\r\nSubject: Project\r\n\r\nhi\r\n")
	orig, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), rootRaw, time.Date(2026, 5, 1, 9, 0, 0, 0, time.UTC), objectstore.FlagSeen)
	if err != nil {
		t.Fatal(err)
	}
	res, err := st.SnoozeMessage(int64(mapi.PrivateFIDInbox), orig.UID, time.Now().UTC().Add(48*time.Hour))
	if err != nil || res.Info.UID == 0 {
		t.Fatalf("SnoozeMessage err=%v res=%+v", err, res)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
}

func assertInboxAwakened(t *testing.T, mboxPath string) {
	t.Helper()
	st, err := objectstore.OpenExisting(mboxPath)
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, st)

	snoozed, err := st.ListMessages(int64(mapi.PrivateFIDSnoozed))
	if err != nil || len(snoozed) != 0 {
		t.Fatalf("snoozed len=%d err=%v, want 0", len(snoozed), err)
	}
	inbox, err := st.ListMessages(int64(mapi.PrivateFIDInbox))
	if err != nil || len(inbox) != 2 {
		t.Fatalf("inbox len=%d err=%v, want 2", len(inbox), err)
	}
	for i := range inbox {
		if inbox[i].Subject == "Project" && inbox[i].Flags&objectstore.FlagSeen != 0 {
			t.Errorf("awakened message should be unread, flags=%d", inbox[i].Flags)
		}
	}
}

func TestDeliveryAwakensSnoozedThreadReply(t *testing.T) {
	mboxPath := filepath.Join(t.TempDir(), "alice")
	accounts := directory.StaticAccounts{"alice@test": {MailboxPath: mboxPath}}
	seedSnoozedRoot(t, mboxPath)

	replyRaw := []byte("From: bob@ext.test\r\nTo: alice@test\r\nMessage-ID: <reply1@ext.test>\r\nIn-Reply-To: <root@ext.test>\r\nReferences: <root@ext.test>\r\nSubject: Re: Project\r\n\r\nupdate\r\n")
	if unresolved, err := Deliver(accounts, "bob@ext.test", []string{"alice@test"}, replyRaw, time.Now().UTC()); err != nil || len(unresolved) != 0 {
		t.Fatalf("Deliver err=%v unresolved=%v", err, unresolved)
	}
	assertInboxAwakened(t, mboxPath)
}
