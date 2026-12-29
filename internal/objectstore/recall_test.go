package objectstore

import (
	"errors"
	"testing"
	"time"

	"hermex/internal/mapi"
)

func seedInboxForRecall(t *testing.T, dir, from, msgID string, read bool) MessageInfo {
	t.Helper()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			t.Fatal(cErr)
		}
	}()
	raw := []byte("From: " + from + "\r\nTo: bob@hermex.test\r\nMessage-ID: " + msgID + "\r\nSubject: Recall Test\r\n\r\nBody\r\n")
	info, err := st.AppendMessage(mapi.PrivateFIDInbox, raw, time.Now(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if read {
		if err := st.SetMessageReadState(info.ID, true); err != nil {
			t.Fatal(err)
		}
	}
	return info
}

func assertHeldInRecoverable(t *testing.T, st *Store, wantID int64) {
	t.Helper()
	heldItems, err := st.ListHeldItems(10)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range heldItems {
		if it.MessageID == wantID {
			return
		}
	}
	t.Errorf("held recalled item %d not preserved in Recoverable Items", wantID)
}

func TestRecallFromInboxMatchingAndHoldSemantics(t *testing.T) {
	dir := t.TempDir()
	seedInboxForRecall(t, dir, "alice@hermex.test", "<m-unread@hermex.test>", false)
	seedInboxForRecall(t, dir, "alice@hermex.test", "<m-read@hermex.test>", true)
	seedInboxForRecall(t, dir, "carol@hermex.test", "<m-other@hermex.test>", false)
	heldInfo := seedInboxForRecall(t, dir, "alice@hermex.test", "<m-held@hermex.test>", false)

	st, err := OpenExisting(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			t.Fatal(cErr)
		}
	}()

	assertRecallOutcome(t, st, "<m-other@hermex.test>", "alice@hermex.test", RecallHooks{}, RecallStatusUnavailable, "wrong sender")
	assertRecallOutcome(t, st, "<m-read@hermex.test>", "alice@hermex.test", RecallHooks{}, RecallStatusRead, "read message")
	assertRecallOutcome(t, st, "<m-unread@hermex.test>", "alice@hermex.test", RecallHooks{
		HoldCheck: func() (bool, error) { return false, errors.New("hold db down") },
	}, RecallStatusUnavailable, "hold-check error")
	assertRecallOutcome(t, st, "<m-unread@hermex.test>", "ALICE@hermex.test", RecallHooks{}, RecallStatusRecalled, "unread")
	assertRecallOutcome(t, st, "<m-held@hermex.test>", "alice@hermex.test", RecallHooks{
		HoldCheck: func() (bool, error) { return true, nil },
	}, RecallStatusRecalled, "held")
	assertHeldInRecoverable(t, st, heldInfo.ID)
}

func assertRecallOutcome(t *testing.T, st *Store, msgID, sender string, hooks RecallHooks, want, label string) {
	t.Helper()
	if got := RecallFromInbox(st, msgID, sender, hooks); got != want {
		t.Errorf("%s recall = %q, want %s", label, got, want)
	}
}
