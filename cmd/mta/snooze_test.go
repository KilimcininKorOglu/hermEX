package main

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func TestSweepOutboxesAwakensDueSnoozes(t *testing.T) {
	root := t.TempDir()
	aliceDir := filepath.Join(root, "alice")
	st, err := objectstore.Open(aliceDir)
	if err != nil {
		t.Fatal(err)
	}
	origTime := time.Date(2026, 4, 1, 8, 0, 0, 0, time.UTC)
	m, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte("From: a@t\r\nSubject: DueSnooze\r\n\r\nhi\r\n"), origTime, objectstore.FlagSeen)
	if err != nil {
		t.Fatal(err)
	}
	res, err := st.SnoozeMessage(int64(mapi.PrivateFIDInbox), m.UID, time.Now().UTC().Add(-time.Minute))
	if err != nil || res.Info.UID == 0 {
		t.Fatalf("SnoozeMessage err=%v res=%+v", err, res)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	accounts := directory.StaticAccounts{"alice@hermex.test": {MailboxPath: aliceDir}}
	sink := &sweepSink{}
	logger := logging.New(sink)
	sweepOutboxes(context.Background(), accounts, sendAsOwner(accounts, nil, "mail.hermex.test", logger), logger)

	if n := folderCount(t, aliceDir, int64(mapi.PrivateFIDSnoozed)); n != 0 {
		t.Errorf("snoozed count = %d, want 0", n)
	}
	if n := folderCount(t, aliceDir, int64(mapi.PrivateFIDInbox)); n != 1 {
		t.Errorf("inbox count = %d, want 1", n)
	}
	if ev, ok := sink.find("snooze.awaken"); !ok || ev.Fields["count"] != 1 {
		t.Errorf("snooze.awaken event = %+v, ok=%v; want count=1", ev, ok)
	}
}
