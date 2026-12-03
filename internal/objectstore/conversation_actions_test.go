package objectstore

import (
	"path/filepath"
	"testing"
	"time"

	"hermex/internal/conversation"
	"hermex/internal/mapi"
)

func openTestConvStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "mbox"))
	mustNoErr(t, "open store", err)
	t.Cleanup(func() { mustClose(t, st) })
	return st
}

func requireConvRule(t *testing.T, st *Store, convID []byte, wantFolder int64) {
	t.Helper()
	got, ok, err := st.GetConversationAlwaysMove(convID)
	mustNoErr(t, "GetConversationAlwaysMove", err)
	wantEq(t, "rule exists", ok, true)
	wantEq(t, "target folder", got, wantFolder)
}

func appendInboxMessage(t *testing.T, st *Store, raw string) MessageInfo {
	t.Helper()
	when := time.Date(2026, 6, 15, 10, 0, 0, 0, time.UTC)
	info, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte(raw), when, 0)
	mustNoErr(t, "AppendMessage", err)
	return info
}

// TestConversationAlwaysMoveStore verifies persistent storage, update,
// deletion, and input validation of conversation MoveAlways rules.
func TestConversationAlwaysMoveStore(t *testing.T) {
	st := openTestConvStore(t)
	rootRaw := []byte("From: a@test\r\nTo: b@test\r\nSubject: Thread Root\r\nMessage-ID: <r1@test>\r\n\r\nhi\r\n")
	convID := conversation.ID(rootRaw)

	if err := st.SetConversationAlwaysMove([]byte("short"), int64(mapi.PrivateFIDDeletedItems)); err == nil {
		t.Fatal("SetConversationAlwaysMove accepted short conversation id, want error")
	}
	if err := st.SetConversationAlwaysMove(convID, 0); err == nil {
		t.Fatal("SetConversationAlwaysMove accepted zero folder id, want error")
	}

	mustNoErr(t, "set deleted rule", st.SetConversationAlwaysMove(convID, int64(mapi.PrivateFIDDeletedItems)))
	requireConvRule(t, st, convID, int64(mapi.PrivateFIDDeletedItems))

	mustNoErr(t, "update archive rule", st.SetConversationAlwaysMove(convID, int64(mapi.PrivateFIDArchive)))
	requireConvRule(t, st, convID, int64(mapi.PrivateFIDArchive))

	mustNoErr(t, "delete rule", st.DeleteConversationAlwaysMove(convID))
	_, ok, err := st.GetConversationAlwaysMove(convID)
	mustNoErr(t, "read deleted rule", err)
	wantEq(t, "deleted rule exists", ok, false)
}

// TestConversationAlwaysMoveApply verifies matching replies are automatically
// moved while unrelated messages and deleted target folders fail safely.
func TestConversationAlwaysMoveApply(t *testing.T) {
	st := openTestConvStore(t)
	rootRaw := []byte("From: a@test\r\nTo: b@test\r\nSubject: Project X\r\nMessage-ID: <root@test>\r\n\r\nhello\r\n")
	convID := conversation.ID(rootRaw)

	targetFolder, err := st.CreateFolder(nil, "MutedThreads")
	mustNoErr(t, "CreateFolder", err)
	mustNoErr(t, "SetConversationAlwaysMove", st.SetConversationAlwaysMove(convID, targetFolder))

	replyInfo := appendInboxMessage(t, st,
		"From: a@test\r\nTo: b@test\r\nSubject: Re: Project X\r\nReferences: <root@test>\r\nMessage-ID: <reply@test>\r\n\r\nfollow up\r\n")
	otherInfo := appendInboxMessage(t, st,
		"From: c@test\r\nTo: b@test\r\nSubject: Unrelated\r\nMessage-ID: <other@test>\r\n\r\nkeep\r\n")

	moved, err := st.ApplyConversationAlwaysMove(replyInfo)
	mustNoErr(t, "ApplyConversationAlwaysMove reply", err)
	wantEq(t, "reply moved", moved, true)

	movedOther, err := st.ApplyConversationAlwaysMove(otherInfo)
	mustNoErr(t, "ApplyConversationAlwaysMove other", err)
	wantEq(t, "other moved", movedOther, false)

	inboxMsgs, err := st.ListMessages(int64(mapi.PrivateFIDInbox))
	mustNoErr(t, "ListMessages Inbox", err)
	wantEq(t, "Inbox count", len(inboxMsgs), 1)
	wantEq(t, "Inbox kept ID", inboxMsgs[0].ID, otherInfo.ID)

	targetMsgs, err := st.ListMessages(targetFolder)
	mustNoErr(t, "ListMessages target", err)
	wantEq(t, "target count", len(targetMsgs), 1)

	mustNoErr(t, "DeleteFolder", st.DeleteFolder(targetFolder))
	reply2Info := appendInboxMessage(t, st,
		"From: a@test\r\nTo: b@test\r\nSubject: Re: Project X\r\nReferences: <root@test>\r\nMessage-ID: <reply2@test>\r\n\r\nsecond\r\n")
	movedDeleted, err := st.ApplyConversationAlwaysMove(reply2Info)
	mustNoErr(t, "ApplyConversationAlwaysMove deleted folder", err)
	wantEq(t, "moved after target deleted", movedDeleted, false)
}
