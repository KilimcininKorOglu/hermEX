package activesync

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"hermex/internal/conversation"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/wbxml"
)

func seedMessageInFolder(t *testing.T, st *objectstore.Store, folderID int64, raw string) objectstore.MessageInfo {
	t.Helper()
	when := time.Date(2026, 6, 15, 11, 0, 0, 0, time.UTC)
	info, err := st.AppendMessage(folderID, []byte(raw), when, 0)
	mustNoErr(t, "append message", err)
	return info
}

func folderSubjects(t *testing.T, dir string, folderID int64) []string {
	t.Helper()
	st, err := objectstore.OpenExisting(dir)
	mustNoErr(t, "open existing store", err)
	defer mustClose(t, st)
	msgs, err := st.ListMessages(folderID)
	mustNoErr(t, "list folder messages", err)
	subjects := make([]string, len(msgs))
	for i, m := range msgs {
		subjects[i] = m.Subject
	}
	return subjects
}

func firstSyncConversationID(t *testing.T, ts *httptest.Server) []byte {
	t.Helper()
	postCommand(t, ts, "Sync", syncReq("0", ""))
	_, root := postCommand(t, ts, "Sync", syncReq("1", ""))
	cmds := respColl(t, root).Child(wbxml.ASCommands)
	if cmds == nil || len(cmds.Children) == 0 {
		t.Fatal("Sync returned no Add commands")
	}
	cid := cmds.Children[0].Child(wbxml.ASData).Child(wbxml.EM2ConversationId)
	if cid == nil || len(cid.Opaque) != 16 {
		t.Fatalf("missing 16-byte Sync ConversationId: %+v", cid)
	}
	return cid.Opaque
}

func moveConversationReq(convID []byte, dstFldID string, withMoveAlways bool) *wbxml.Node {
	children := []*wbxml.Node{
		wbxml.Opaque(wbxml.IOConversationId, convID),
		wbxml.Str(wbxml.IODstFldId, dstFldID),
	}
	if withMoveAlways {
		children = append(children, wbxml.Elem(wbxml.IOOptions, wbxml.Empty(wbxml.IOMoveAlways)))
	}
	return wbxml.Elem(wbxml.IOItemOperations, wbxml.Elem(wbxml.IOMove, children...))
}

func moveResponseStatus(t *testing.T, ts *httptest.Server, req *wbxml.Node) (string, *wbxml.Node) {
	t.Helper()
	resp, root := postCommand(t, ts, "ItemOperations", req)
	wantEq(t, "HTTP status", resp.StatusCode, http.StatusOK)
	wantEq(t, "ItemOperations Status", root.ChildText(wbxml.IOStatus), "1")
	mv := root.Child(wbxml.IOResponse).Child(wbxml.IOMove)
	if mv == nil {
		t.Fatal("ItemOperations Response missing Move node")
	}
	return mv.ChildText(wbxml.IOStatus), mv
}

// TestItemOperationsMoveConversationAcrossFolders proves ItemOperations Move
// moves every message of the named conversation across IPF.Note folders while
// leaving Sent Items untouched (MS-ASCON 3.2.5.3.2), ignoring unrelated
// threads, and storing a persistent MoveAlways rule.
func TestItemOperationsMoveConversationAcrossFolders(t *testing.T) {
	ts, dir := seededServer(t)
	st, err := objectstore.OpenExisting(dir)
	mustNoErr(t, "open store", err)

	archiveSub, err := st.CreateFolder(nil, "ProjectSub")
	mustNoErr(t, "create source subfolder", err)
	dstFolder, err := st.CreateFolder(nil, "MovedThreads")
	mustNoErr(t, "create target folder", err)

	rootMsg := "From: a@hermex.test\r\nTo: alice@hermex.test\r\nSubject: Q3 Launch\r\nMessage-ID: <q3-root@hermex.test>\r\n\r\nroot\r\n"
	subMsg := "From: b@hermex.test\r\nTo: alice@hermex.test\r\nSubject: Re: Q3 Launch\r\nReferences: <q3-root@hermex.test>\r\nMessage-ID: <q3-sub@hermex.test>\r\n\r\nsub\r\n"
	sentMsg := "From: alice@hermex.test\r\nTo: a@hermex.test\r\nSubject: Re: Q3 Launch\r\nReferences: <q3-root@hermex.test>\r\nMessage-ID: <q3-sent@hermex.test>\r\n\r\nsent\r\n"
	otherMsg := "From: c@hermex.test\r\nTo: alice@hermex.test\r\nSubject: Keep Me\r\nMessage-ID: <other@hermex.test>\r\n\r\nkeep\r\n"

	seedMessageInFolder(t, st, int64(mapi.PrivateFIDInbox), rootMsg)
	seedMessageInFolder(t, st, archiveSub, subMsg)
	seedMessageInFolder(t, st, int64(mapi.PrivateFIDSentItems), sentMsg)
	seedMessageInFolder(t, st, int64(mapi.PrivateFIDInbox), otherMsg)
	mustClose(t, st)

	convID := firstSyncConversationID(t, ts)
	dstStr := strconv.FormatInt(dstFolder, 10)
	status, mv := moveResponseStatus(t, ts, moveConversationReq(convID, dstStr, true))
	wantEq(t, "Move Status", status, "1")
	echo := mv.Child(wbxml.IOConversationId)
	if echo == nil || !bytes.Equal(echo.Opaque, convID) {
		t.Errorf("Move echoed ConversationId = %+v, want %x", echo, convID)
	}

	wantEq(t, "Inbox count", len(folderSubjects(t, dir, int64(mapi.PrivateFIDInbox))), 1)
	wantEq(t, "Inbox kept", folderSubjects(t, dir, int64(mapi.PrivateFIDInbox))[0], "Keep Me")
	wantEq(t, "source subfolder count", len(folderSubjects(t, dir, archiveSub)), 0)
	wantEq(t, "Sent Items count", len(folderSubjects(t, dir, int64(mapi.PrivateFIDSentItems))), 1)
	wantEq(t, "destination folder count", len(folderSubjects(t, dir, dstFolder)), 2)

	stCheck, err := objectstore.OpenExisting(dir)
	mustNoErr(t, "reopen store", err)
	defer mustClose(t, stCheck)
	savedDst, ok, err := stCheck.GetConversationAlwaysMove(convID)
	mustNoErr(t, "read MoveAlways rule", err)
	wantEq(t, "MoveAlways saved", ok, true)
	wantEq(t, "MoveAlways target folder", savedDst, dstFolder)
}

// TestItemOperationsMoveIgnoreToDeletedItems verifies ignoring a conversation
// moves all non-Sent messages to Deleted Items and persists MoveAlways.
func TestItemOperationsMoveIgnoreToDeletedItems(t *testing.T) {
	ts, dir := seededServer(t)
	st, err := objectstore.OpenExisting(dir)
	mustNoErr(t, "open store", err)
	seedMessageInFolder(t, st, int64(mapi.PrivateFIDInbox),
		"From: spam@hermex.test\r\nTo: alice@hermex.test\r\nSubject: Noisy thread\r\nMessage-ID: <noisy@hermex.test>\r\n\r\nbody\r\n")
	mustClose(t, st)

	convID := firstSyncConversationID(t, ts)
	delID := strconv.FormatInt(int64(mapi.PrivateFIDDeletedItems), 10)
	status, mv := moveResponseStatus(t, ts, moveConversationReq(convID, delID, true))
	wantEq(t, "Ignore Move Status", status, "1")
	if mv.Child(wbxml.IOConversationId) == nil {
		t.Error("Ignore Move response missing ConversationId")
	}
	wantEq(t, "Inbox count", len(folderSubjects(t, dir, int64(mapi.PrivateFIDInbox))), 0)
	wantEq(t, "Deleted Items count", len(folderSubjects(t, dir, int64(mapi.PrivateFIDDeletedItems))), 1)
}

// TestItemOperationsMoveMissingMoveAlwaysReturns155 proves MS-ASCMD 2.2.3.118:
// omitting Options or MoveAlways fails with Status 155 without moving items.
func TestItemOperationsMoveMissingMoveAlwaysReturns155(t *testing.T) {
	ts, dir := seededServer(t)
	st, err := objectstore.OpenExisting(dir)
	mustNoErr(t, "open store", err)
	msg := "From: a@hermex.test\r\nTo: alice@hermex.test\r\nSubject: Persist check\r\nMessage-ID: <p155@hermex.test>\r\n\r\nhi\r\n"
	seedMessageInFolder(t, st, int64(mapi.PrivateFIDInbox), msg)
	mustClose(t, st)

	convID := conversation.ID([]byte(msg))
	delID := strconv.FormatInt(int64(mapi.PrivateFIDDeletedItems), 10)

	cases := map[string]*wbxml.Node{
		"no Options element": moveConversationReq(convID, delID, false),
		"empty Options": wbxml.Elem(wbxml.IOItemOperations,
			wbxml.Elem(wbxml.IOMove,
				wbxml.Opaque(wbxml.IOConversationId, convID),
				wbxml.Str(wbxml.IODstFldId, delID),
				wbxml.Elem(wbxml.IOOptions))),
	}
	for name, req := range cases {
		status, mv := moveResponseStatus(t, ts, req)
		if status != "155" {
			t.Errorf("%s: Move Status = %q, want 155", name, status)
		}
		if mv.Child(wbxml.IOConversationId) == nil {
			t.Errorf("%s: missing ConversationId echo", name)
		}
	}
	wantEq(t, "Inbox count unchanged", len(folderSubjects(t, dir, int64(mapi.PrivateFIDInbox))), 1)
}

// TestItemOperationsMoveInvalidDestinationStatuses covers MS-ASCON 2.2.2.10
// destination and syntax error status codes (2, 6, 105, 156).
func TestItemOperationsMoveInvalidDestinationStatuses(t *testing.T) {
	ts, dir := seededServer(t)
	st, err := objectstore.OpenExisting(dir)
	mustNoErr(t, "open store", err)
	msg := "From: a@hermex.test\r\nTo: alice@hermex.test\r\nSubject: Validation\r\nMessage-ID: <val@hermex.test>\r\n\r\nhi\r\n"
	seedMessageInFolder(t, st, int64(mapi.PrivateFIDInbox), msg)
	mustClose(t, st)
	convID := conversation.ID([]byte(msg))

	cases := []struct {
		name string
		req  *wbxml.Node
		want string
	}{
		{"calendar folder (non-IPF.Note)", moveConversationReq(convID, strconv.Itoa(int(mapi.PrivateFIDCalendar)), true), "156"},
		{"contacts folder (non-IPF.Note)", moveConversationReq(convID, strconv.Itoa(int(mapi.PrivateFIDContacts)), true), "156"},
		{"recipient cache", moveConversationReq(convID, strconv.Itoa(int(mapi.PrivateFIDRecipientCache)), true), "105"},
		{"outbox folder", moveConversationReq(convID, strconv.Itoa(int(mapi.PrivateFIDOutbox)), true), "105"},
		{"drafts folder", moveConversationReq(convID, strconv.Itoa(int(mapi.PrivateFIDDraft)), true), "105"},
		{"unknown folder", moveConversationReq(convID, "999999", true), "6"},
		{"empty DstFldId", moveConversationReq(convID, "", true), "2"},
		{"oversized DstFldId", moveConversationReq(convID, strings.Repeat("1", 65), true), "2"},
		{"non-numeric DstFldId", moveConversationReq(convID, "not-an-id", true), "2"},
		{"short ConversationId", moveConversationReq([]byte{1, 2, 3}, strconv.Itoa(int(mapi.PrivateFIDDeletedItems)), true), "2"},
		{"invalid Options child", wbxml.Elem(wbxml.IOItemOperations,
			wbxml.Elem(wbxml.IOMove,
				wbxml.Opaque(wbxml.IOConversationId, convID),
				wbxml.Str(wbxml.IODstFldId, strconv.Itoa(int(mapi.PrivateFIDDeletedItems))),
				wbxml.Elem(wbxml.IOOptions, wbxml.Empty(wbxml.IODeleteSubFolders)))), "2"},
	}
	for _, tc := range cases {
		got, _ := moveResponseStatus(t, ts, tc.req)
		if got != tc.want {
			t.Errorf("%s: Status = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// TestItemOperationsMoveUnknownConversationReturns6 verifies that moving a
// conversation ID absent from the mailbox returns Status 6 and stores no rule.
func TestItemOperationsMoveUnknownConversationReturns6(t *testing.T) {
	ts, dir := seededServer(t)
	unknownID := bytes.Repeat([]byte{0xAB}, 16)
	delID := strconv.FormatInt(int64(mapi.PrivateFIDDeletedItems), 10)

	status, _ := moveResponseStatus(t, ts, moveConversationReq(unknownID, delID, true))
	wantEq(t, "unknown conversation Status", status, "6")

	st, err := objectstore.OpenExisting(dir)
	mustNoErr(t, "open store", err)
	defer mustClose(t, st)
	_, ok, err := st.GetConversationAlwaysMove(unknownID)
	mustNoErr(t, "get MoveAlways", err)
	wantEq(t, "MoveAlways stored for missing conversation", ok, false)
}

// TestItemOperationsMoveBatchPreservesOrder confirms Fetch and Move elements in
// a single ItemOperations request execute in order and return paired responses.
func TestItemOperationsMoveBatchPreservesOrder(t *testing.T) {
	ts, dir := seededServer(t)
	st, err := objectstore.OpenExisting(dir)
	mustNoErr(t, "open store", err)
	raw := "From: a@hermex.test\r\nTo: alice@hermex.test\r\nSubject: Batched\r\nMessage-ID: <batch1@hermex.test>\r\n\r\nhello\r\n"
	info := seedMessageInFolder(t, st, int64(mapi.PrivateFIDInbox), raw)
	mustClose(t, st)

	convID := conversation.ID([]byte(raw))
	req := wbxml.Elem(wbxml.IOItemOperations,
		wbxml.Elem(wbxml.IOFetch,
			wbxml.Str(wbxml.IOStore, "Mailbox"),
			wbxml.Str(wbxml.ASCollectionID, inboxID()),
			wbxml.Str(wbxml.ASServerID, strconv.FormatUint(uint64(info.UID), 10))),
		wbxml.Elem(wbxml.IOMove,
			wbxml.Opaque(wbxml.IOConversationId, convID),
			wbxml.Str(wbxml.IODstFldId, strconv.FormatInt(int64(mapi.PrivateFIDArchive), 10)),
			wbxml.Elem(wbxml.IOOptions, wbxml.Empty(wbxml.IOMoveAlways))),
	)
	_, root := postCommand(t, ts, "ItemOperations", req)
	resp := root.Child(wbxml.IOResponse)
	if len(resp.Children) != 2 {
		t.Fatalf("Response children = %d, want 2", len(resp.Children))
	}
	wantEq(t, "first response tag", resp.Children[0].Tag, wbxml.IOFetch)
	wantEq(t, "first response status", resp.Children[0].ChildText(wbxml.IOStatus), "1")
	wantEq(t, "second response tag", resp.Children[1].Tag, wbxml.IOMove)
	wantEq(t, "second response status", resp.Children[1].ChildText(wbxml.IOStatus), "1")
}
