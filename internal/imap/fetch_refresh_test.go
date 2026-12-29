package imap

import (
	"strconv"
	"testing"

	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func TestIMAPFetchRefreshesExternalFlagsWithoutNoop(t *testing.T) {
	ts := startServer(t)
	c := ts.client
	c.mustOK("a1", "LOGIN alice secret")
	c.mustOK("a2", "SELECT INBOX")

	msgs := listInboxMsgsForTest(t, ts.path)
	if len(msgs) < 2 {
		t.Fatalf("seeded inbox has %d messages, want at least 2", len(msgs))
	}
	setExternalFollowupFlag(t, ts.path, msgs[0].ID, objectstore.FlagStatusFlagged)
	assertUIDFetchFlag(t, c, "a3", msgs[0].UID, true)

	setExternalFollowupFlag(t, ts.path, msgs[0].ID, objectstore.FlagStatusComplete)
	assertUIDFetchFlag(t, c, "a4", msgs[0].UID, false)

	// Non-peek BODY[] must preserve an external \Flagged bit when adding \Seen.
	setExternalFollowupFlag(t, ts.path, msgs[0].ID, objectstore.FlagStatusFlagged)
	deleteInboxMsgForTest(t, ts.path, msgs[1].UID)
	un := c.mustOK("a5", "FETCH 1 (FLAGS BODY[])")
	if !containsSubstr(un, `\Flagged`) || !containsSubstr(un, `\Seen`) {
		t.Fatalf("FETCH 1 (FLAGS BODY[]) = %v, want both \\Flagged and \\Seen", un)
	}
	if containsSubstr(un, "EXPUNGE") {
		t.Fatalf("FETCH emitted untagged EXPUNGE (violates RFC 9051 §7.5.1): %v", un)
	}
}

func TestIMAPFetchFlagRefreshFailureLogsEvent(t *testing.T) {
	sink := &captureSink{}
	st := closedStore(t)
	c := &conn{
		srv:   &Server{Logger: logging.New(sink)},
		user:  "bob@hermex.test",
		st:    st,
		state: stateSelected,
		sel:   &selectedMailbox{id: mapi.PrivateFIDInbox, path: "INBOX", msgs: []objectstore.MessageInfo{{UID: 7}}},
	}
	c.refreshSelectedFlags([]fetchItem{{kind: "FLAGS"}}, fetchModifiers{})
	if findEvent(sink.snapshot(), "fetch.flags.refresh.fail") == nil {
		t.Fatal("expected fetch.flags.refresh.fail event on closed store")
	}
}

func listInboxMsgsForTest(t *testing.T, path string) []objectstore.MessageInfo {
	t.Helper()
	st, err := objectstore.OpenExisting(path)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			t.Fatalf("close store: %v", cErr)
		}
	}()
	msgs, err := st.ListMessages(int64(mapi.PrivateFIDInbox))
	if err != nil {
		t.Fatalf("list inbox: %v", err)
	}
	return msgs
}

func setExternalFollowupFlag(t *testing.T, path string, msgID int64, status int32) {
	t.Helper()
	st, err := objectstore.OpenExisting(path)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			t.Fatalf("close store: %v", cErr)
		}
	}()
	if err := st.SetFollowupFlag(msgID, objectstore.FollowupFlag{Status: status, Color: objectstore.FlagColorRed}); err != nil {
		t.Fatalf("SetFollowupFlag(%d): %v", status, err)
	}
}

func deleteInboxMsgForTest(t *testing.T, path string, uid uint32) {
	t.Helper()
	st, err := objectstore.OpenExisting(path)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			t.Fatalf("close store: %v", cErr)
		}
	}()
	if err := st.DeleteMessage(int64(mapi.PrivateFIDInbox), uid); err != nil {
		t.Fatalf("DeleteMessage(%d): %v", uid, err)
	}
}

func assertUIDFetchFlag(t *testing.T, c *testClient, tag string, uid uint32, wantFlagged bool) {
	t.Helper()
	cmd := "UID FETCH " + strconv.FormatUint(uint64(uid), 10) + " (FLAGS)"
	un := c.mustOK(tag, cmd)
	got := containsSubstr(un, `\Flagged`)
	if got != wantFlagged {
		t.Fatalf("%s = %v, want \\Flagged=%t", cmd, un, wantFlagged)
	}
}
