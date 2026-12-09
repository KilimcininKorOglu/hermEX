package activesync

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
	"hermex/internal/oxtask"
	"hermex/internal/wbxml"
)

func draftsID() string { return strconv.FormatInt(int64(mapi.PrivateFIDDraft), 10) }

func syncReqColl(collID, key string, opts *wbxml.Node, cmds ...*wbxml.Node) *wbxml.Node {
	children := []*wbxml.Node{
		wbxml.Str(wbxml.ASSyncKey, key),
		wbxml.Str(wbxml.ASCollectionID, collID),
	}
	if opts != nil {
		children = append(children, opts)
	}
	if len(cmds) > 0 {
		children = append(children, wbxml.Elem(wbxml.ASCommands, cmds...))
	}
	return wbxml.Elem(wbxml.ASSync, wbxml.Elem(wbxml.ASCollections, wbxml.Elem(wbxml.ASCollection, children...)))
}

func postCommandProto(t *testing.T, ts *httptest.Server, cmd, proto string, body *wbxml.Node) *wbxml.Node {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost,
		ts.URL+"/Microsoft-Server-ActiveSync?Cmd="+cmd+"&User="+testUser+"&DeviceId=dev1&DeviceType=iPhone",
		strings.NewReader(string(wbxml.Marshal(body))))
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth(testUser, testPass)
	req.Header.Set("Content-Type", "application/vnd.ms-sync.wbxml")
	req.Header.Set("MS-ASProtocolVersion", proto)
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%s (%s): HTTP %d", cmd, proto, resp.StatusCode)
	}
	raw, err := io.ReadAll(resp.Body)
	mustNoErr(t, "read response", err)
	if len(raw) == 0 {
		return nil
	}
	node, err := wbxml.Unmarshal(raw)
	mustNoErr(t, "decode WBXML", err)
	return node
}

func TestDraftSyncAddRejectedOutsideDraftsOrPre16(t *testing.T) {
	ts, seededKey := seededServer(t)
	if seededKey == "" {
		t.Fatal("seededServer returned empty policy key")
	}
	postCommandProto(t, ts, "Sync", "16.1", syncReqColl(inboxID(), "0", nil))
	addCmd := wbxml.Elem(wbxml.ASAdd,
		wbxml.Str(wbxml.ASClientID, "c1"),
		wbxml.Elem(wbxml.ASData, wbxml.Str(wbxml.EMSubject, "NotAllowed")))
	root := postCommandProto(t, ts, "Sync", "16.1", syncReqColl(inboxID(), "1", nil, addCmd))
	resp := respColl(t, root).Child(wbxml.ASResponses)
	if resp == nil || resp.Child(wbxml.ASAdd) == nil {
		t.Fatal("missing Add response")
	}
	wantEq(t, "Inbox Add status", resp.Child(wbxml.ASAdd).ChildText(wbxml.ASStatus), "6")

	postCommandProto(t, ts, "Sync", "14.1", syncReqColl(draftsID(), "0", nil))
	root14 := postCommandProto(t, ts, "Sync", "14.1", syncReqColl(draftsID(), "1", nil, addCmd))
	resp14 := respColl(t, root14).Child(wbxml.ASResponses)
	if resp14 == nil || resp14.Child(wbxml.ASAdd) == nil {
		t.Fatal("missing 14.1 Drafts Add response")
	}
	wantEq(t, "14.1 Drafts Add status", resp14.Child(wbxml.ASAdd).ChildText(wbxml.ASStatus), "6")
}

func TestDraftSyncAddChangeAttachmentsAndSend(t *testing.T) {
	ts, dir := seededServer(t)
	postCommandProto(t, ts, "Sync", "16.1", syncReqColl(draftsID(), "0", nil))

	attContent := base64.StdEncoding.EncodeToString([]byte("draft attachment payload"))
	addDraft := wbxml.Elem(wbxml.ASAdd,
		wbxml.Str(wbxml.ASClientID, "draft-cli-1"),
		wbxml.Elem(wbxml.ASData,
			wbxml.Str(wbxml.EMSubject, "Draft v1"),
			wbxml.Str(wbxml.EMTo, "bob@hermex.test"),
			wbxml.Str(wbxml.EM2Bcc, "hidden@hermex.test"),
			wbxml.Elem(wbxml.ABBody,
				wbxml.Str(wbxml.ABType, "1"),
				wbxml.Str(wbxml.ABData, "Hello draft v1")),
			wbxml.Elem(wbxml.ABAttachments,
				wbxml.Elem(wbxml.ABAdd,
					wbxml.Str(wbxml.ABClientId, "att-c1"),
					wbxml.Str(wbxml.ABAttDisplayName, "hello.txt"),
					wbxml.Str(wbxml.ABContent, attContent),
					wbxml.Str(wbxml.ABContentType, "text/plain"),
				),
			),
		),
	)

	root1 := postCommandProto(t, ts, "Sync", "16.1", syncReqColl(draftsID(), "1", nil, addDraft))
	coll1 := respColl(t, root1)
	addResp := coll1.Child(wbxml.ASResponses).Child(wbxml.ASAdd)
	wantEq(t, "Draft Add status", addResp.ChildText(wbxml.ASStatus), "1")
	serverID := addResp.ChildText(wbxml.ASServerID)
	if serverID == "" {
		t.Fatal("Draft Add returned empty ServerID")
	}
	attResp := addResp.Child(wbxml.ASData).Child(wbxml.ABAttachments).Child(wbxml.ABAttachment)
	wantEq(t, "Attachment ClientId", attResp.ChildText(wbxml.ABClientId), "att-c1")
	fileReference := attResp.ChildText(wbxml.ABFileReference)
	if fileReference == "" {
		t.Fatal("missing FileReference for ABAdd")
	}

	editDraft := wbxml.Elem(wbxml.ASChange,
		wbxml.Str(wbxml.ASServerID, serverID),
		wbxml.Elem(wbxml.ASData,
			wbxml.Str(wbxml.EMSubject, "Draft v2 in-place"),
			wbxml.Elem(wbxml.ABBody, wbxml.Str(wbxml.ABType, "1"), wbxml.Str(wbxml.ABData, "Updated draft body")),
			wbxml.Elem(wbxml.ABAttachments, wbxml.Elem(wbxml.ABDelete, wbxml.Str(wbxml.ABFileReference, fileReference))),
		),
	)
	root2 := postCommandProto(t, ts, "Sync", "16.1", syncReqColl(draftsID(), "2", nil, editDraft))
	coll2 := respColl(t, root2)
	adds2, changes2, deletes2 := countCmds(coll2)
	wantEq(t, "echoed adds", adds2, 0)
	wantEq(t, "echoed changes", changes2, 0)
	wantEq(t, "echoed deletes", deletes2, 0)

	verifyDraftUpdatedInStore(t, dir, serverID)
	sendAndVerifyDraft(t, ts, dir, coll2.ChildText(wbxml.ASSyncKey), serverID)
}

func verifyDraftUpdatedInStore(t *testing.T, dir, serverID string) {
	t.Helper()
	st, err := objectstore.Open(dir)
	mustNoErr(t, "open store", err)
	draftMsgs, err := st.ListMessages(int64(mapi.PrivateFIDDraft))
	mustNoErr(t, "list drafts", err)
	wantEq(t, "draft count after edit", len(draftMsgs), 1)
	wantEq(t, "UID preserved in-place", strconv.FormatUint(uint64(draftMsgs[0].UID), 10), serverID)
	wantEq(t, "Subject updated in-place", draftMsgs[0].Subject, "Draft v2 in-place")
	wantEq(t, "Attachments cleared", draftMsgs[0].HasAttachments, false)
	mustClose(t, st)
}

func sendAndVerifyDraft(t *testing.T, ts *httptest.Server, dir, syncKey, serverID string) {
	t.Helper()
	sendBadDraft := wbxml.Elem(wbxml.ASAdd,
		wbxml.Str(wbxml.ASClientID, "draft-no-rcpt"),
		wbxml.Elem(wbxml.ASData, wbxml.Str(wbxml.EMSubject, "NoRcpt")),
		wbxml.Empty(wbxml.EM2Send),
	)
	rootNoRcpt := postCommandProto(t, ts, "Sync", "16.1", syncReqColl(draftsID(), syncKey, nil, sendBadDraft))
	noRcptResp := respColl(t, rootNoRcpt).Child(wbxml.ASResponses).Child(wbxml.ASAdd)
	wantEq(t, "Send without recipients status", noRcptResp.ChildText(wbxml.ASStatus), "183")

	sendExisting := wbxml.Elem(wbxml.ASChange,
		wbxml.Str(wbxml.ASServerID, serverID),
		wbxml.Empty(wbxml.EM2Send),
	)
	nextKey := respColl(t, rootNoRcpt).ChildText(wbxml.ASSyncKey)
	rootSend := postCommandProto(t, ts, "Sync", "16.1", syncReqColl(draftsID(), nextKey, nil, sendExisting))
	sendResp := respColl(t, rootSend).Child(wbxml.ASResponses).Child(wbxml.ASChange)
	wantEq(t, "Draft Send status", sendResp.ChildText(wbxml.ASStatus), "1")

	st2, err := objectstore.Open(dir)
	mustNoErr(t, "open store after send", err)
	sentMsgs, err := st2.ListMessages(int64(mapi.PrivateFIDSentItems))
	mustNoErr(t, "list sent", err)
	wantEq(t, "sent copy saved", len(sentMsgs), 1)
	wantEq(t, "sent subject", sentMsgs[0].Subject, "Draft v2 in-place")
	mustClose(t, st2)
}

func TestSyncEmailFlagCategoriesImportanceAndValidation(t *testing.T) {
	ts, dir := seededServer(t)
	seedInbox(t, dir, 1)
	postCommandProto(t, ts, "Sync", "16.1", syncReqColl(inboxID(), "0", nil))
	sync1 := postCommandProto(t, ts, "Sync", "16.1", syncReqColl(inboxID(), "1", nil))
	key := respColl(t, sync1).ChildText(wbxml.ASSyncKey)
	uid := firstUID(t, dir)
	sid := strconv.FormatUint(uint64(uid), 10)

	badFlagPartialDates := wbxml.Elem(wbxml.ASChange, wbxml.Str(wbxml.ASServerID, sid),
		wbxml.Elem(wbxml.ASData,
			wbxml.Elem(wbxml.EMFlag,
				wbxml.Str(wbxml.EMFlagStatus, "2"),
				wbxml.Str(wbxml.TKStartDate, "2026-06-19T09:00:00.000Z"),
			)))
	badImportance := wbxml.Elem(wbxml.ASChange, wbxml.Str(wbxml.ASServerID, sid),
		wbxml.Elem(wbxml.ASData, wbxml.Str(wbxml.EMImportance, "9")))
	rootBad := postCommandProto(t, ts, "Sync", "16.1", syncReqColl(inboxID(), key, nil, badFlagPartialDates, badImportance))
	key = respColl(t, rootBad).ChildText(wbxml.ASSyncKey)
	badResps := respColl(t, rootBad).Child(wbxml.ASResponses)
	if badResps == nil || len(badResps.Children) != 2 {
		t.Fatalf("expected 2 validation error responses, got %+v", badResps)
	}
	wantEq(t, "bad Flag dates status", badResps.Children[0].ChildText(wbxml.ASStatus), "6")
	wantEq(t, "bad Importance status", badResps.Children[1].ChildText(wbxml.ASStatus), "6")

	goodChange := wbxml.Elem(wbxml.ASChange, wbxml.Str(wbxml.ASServerID, sid),
		wbxml.Elem(wbxml.ASData,
			wbxml.Str(wbxml.EMImportance, "2"),
			wbxml.Elem(wbxml.EMCategories, wbxml.Str(wbxml.EMCategory, "Urgent"), wbxml.Str(wbxml.EMCategory, "Work")),
			wbxml.Elem(wbxml.EMFlag,
				wbxml.Str(wbxml.EMFlagStatus, "2"),
				wbxml.Str(wbxml.EMFlagType, "Follow up"),
				wbxml.Str(wbxml.TKSubject, "Review ASAP"),
				wbxml.Str(wbxml.TKStartDate, "2026-06-19T09:00:00.000Z"),
				wbxml.Str(wbxml.TKUtcStartDate, "2026-06-19T09:00:00.000Z"),
				wbxml.Str(wbxml.TKDueDate, "2026-06-20T09:00:00.000Z"),
				wbxml.Str(wbxml.TKUtcDueDate, "2026-06-20T09:00:00.000Z"),
				wbxml.Str(wbxml.TKReminderSet, "1"),
				wbxml.Str(wbxml.TKReminderTime, "2026-06-20T08:00:00.000Z"),
			),
		),
	)
	rootGood := postCommandProto(t, ts, "Sync", "16.1", syncReqColl(inboxID(), key, nil, goodChange))
	key = respColl(t, rootGood).ChildText(wbxml.ASSyncKey)

	st, err := objectstore.Open(dir)
	mustNoErr(t, "open store", err)
	m, err := st.MessageByUID(int64(mapi.PrivateFIDInbox), uid)
	mustNoErr(t, "MessageByUID", err)
	wantEq(t, "IMAP \\Flagged set", m.Flags&objectstore.FlagFlagged != 0, true)

	mustNoErr(t, "server-side SetCategories", st.SetCategories(m.ID, []string{"ServerCat"}))
	mustClose(t, st)

	rootDelta := postCommandProto(t, ts, "Sync", "16.1", syncReqColl(inboxID(), key, nil))
	collDelta := respColl(t, rootDelta)
	addsD, changesD, deletesD := countCmds(collDelta)
	wantEq(t, "delta adds", addsD, 0)
	wantEq(t, "delta changes", changesD, 1)
	wantEq(t, "delta deletes", deletesD, 0)
	chgData := collDelta.Child(wbxml.ASCommands).Children[0].Child(wbxml.ASData)
	wantEq(t, "delta synced ServerCat", chgData.Child(wbxml.EMCategories).ChildText(wbxml.EMCategory), "ServerCat")
}

func TestSyncFilterTypeStickyOptionsSoftDeleteAndReplay(t *testing.T) {
	ts, dir := seededServer(t)
	seedTwoDatesInInbox(t, dir)

	postCommandProto(t, ts, "Sync", "16.1", syncReqColl(inboxID(), "0", nil))
	badOpts := wbxml.Elem(wbxml.ASOptions, wbxml.Str(wbxml.ASFilterType, "8"))
	rootBadFT := postCommandProto(t, ts, "Sync", "16.1", syncReqColl(inboxID(), "1", badOpts))
	wantEq(t, "Email FilterType 8 Sync status", respColl(t, rootBadFT).ChildText(wbxml.ASStatus), "4")

	estReq := wbxml.Elem(wbxml.GIEGetItemEstimate, wbxml.Elem(wbxml.GIECollections,
		wbxml.Elem(wbxml.GIECollection,
			wbxml.Str(wbxml.ASCollectionID, inboxID()),
			wbxml.Str(wbxml.ASSyncKey, "1"),
			badOpts)))
	estResp := postCommandProto(t, ts, "GetItemEstimate", "16.1", estReq)
	wantEq(t, "Email FilterType 8 GetItemEstimate status", estResp.Child(wbxml.GIEResponse).ChildText(wbxml.GIEStatus), "110")

	allOpts := wbxml.Elem(wbxml.ASOptions, wbxml.Str(wbxml.ASFilterType, "0"))
	syncAll := postCommandProto(t, ts, "Sync", "16.1", syncReqColl(inboxID(), "1", allOpts))
	collAll := respColl(t, syncAll)
	addsAll, chgAll, delAll := countCmds(collAll)
	wantEq(t, "initial FilterType 0 adds", addsAll, 2)
	wantEq(t, "initial FilterType 0 changes", chgAll, 0)
	wantEq(t, "initial FilterType 0 deletes", delAll, 0)
	wantEq(t, "next key after key 1", collAll.ChildText(wbxml.ASSyncKey), "2")

	// Replay SyncKey 1 to verify cached recovery.
	replayed := postCommandProto(t, ts, "Sync", "16.1", syncReqColl(inboxID(), "1", allOpts))
	collReplay := respColl(t, replayed)
	addsRep, chgRep, delRep := countCmds(collReplay)
	wantEq(t, "replayed SyncKey 1 key", collReplay.ChildText(wbxml.ASSyncKey), "2")
	wantEq(t, "replayed adds", addsRep, 2)
	wantEq(t, "replayed changes", chgRep, 0)
	wantEq(t, "replayed deletes", delRep, 0)

	dayOpts := wbxml.Elem(wbxml.ASOptions, wbxml.Str(wbxml.ASFilterType, "1"))
	syncDay := postCommandProto(t, ts, "Sync", "16.1", syncReqColl(inboxID(), "2", dayOpts))
	verifySoftDeleteCount(t, respColl(t, syncDay), 1)

	verifyTasksFilterType8(t, ts, dir)
}

func seedTwoDatesInInbox(t *testing.T, dir string) {
	t.Helper()
	st, err := objectstore.Open(dir)
	mustNoErr(t, "open store", err)
	recent := time.Now().UTC().Add(-2 * time.Hour)
	old := time.Now().UTC().AddDate(0, -2, 0)
	info1, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte("From: a@test.local\r\nSubject: RecentMsg\r\n\r\nhi"), recent, 0)
	mustNoErr(t, "append recent", err)
	if info1.UID == 0 {
		t.Fatal("expected nonzero UID")
	}
	info2, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte("From: b@test.local\r\nSubject: OldMsg\r\n\r\nold"), old, 0)
	mustNoErr(t, "append old", err)
	if info2.UID == 0 {
		t.Fatal("expected nonzero UID")
	}
	mustClose(t, st)
}

func verifySoftDeleteCount(t *testing.T, coll *wbxml.Node, want int) {
	t.Helper()
	softDeletes := 0
	for _, cmd := range coll.Child(wbxml.ASCommands).Children {
		if cmd.Tag == wbxml.ASSoftDelete {
			softDeletes++
		}
		if cmd.Tag == wbxml.ASDelete {
			t.Fatal("expected SoftDelete instead of hard Delete on FilterType contraction")
		}
	}
	wantEq(t, "SoftDelete count for aged item", softDeletes, want)
}

func verifyTasksFilterType8(t *testing.T, ts *httptest.Server, dir string) {
	t.Helper()
	st, err := objectstore.Open(dir)
	mustNoErr(t, "open store", err)
	for _, task := range []oxtask.Task{
		{Subject: "Done Task", Complete: true, DateCompleted: time.Now().UTC(), Sensitivity: -1, Importance: 1},
		{Subject: "Open Task", Complete: false, Sensitivity: -1, Importance: 1},
	} {
		props, perr := oxtask.ToProps(task, st.GetNamedPropIDs)
		mustNoErr(t, "ToProps task", perr)
		id, cerr := st.CreateMessage(int64(mapi.PrivateFIDTasks), &oxcmail.Message{Props: props})
		mustNoErr(t, "CreateMessage task", cerr)
		if id <= 0 {
			t.Fatal("expected positive task id")
		}
	}
	mustClose(t, st)

	tasksID := strconv.FormatInt(int64(mapi.PrivateFIDTasks), 10)
	postCommandProto(t, ts, "Sync", "16.1", syncReqColl(tasksID, "0", nil))
	tasksSync := postCommandProto(t, ts, "Sync", "16.1", syncReqColl(tasksID, "1",
		wbxml.Elem(wbxml.ASOptions, wbxml.Str(wbxml.ASFilterType, "8"))))
	tAdds, tChg, tDel := countCmds(respColl(t, tasksSync))
	wantEq(t, "Tasks FilterType 8 incomplete adds", tAdds, 1)
	wantEq(t, "Tasks FilterType 8 changes", tChg, 0)
	wantEq(t, "Tasks FilterType 8 deletes", tDel, 0)
}
