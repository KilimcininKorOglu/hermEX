package rop

import (
	"testing"
	"time"

	"hermex/internal/ext"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func buildAbortSubmitReq(inIdx uint8, folderEID, msgEID uint64) []byte {
	b := ext.NewPush(ext.FlagUTF16)
	b.Uint8(ropAbortSubmit)
	b.Uint8(0)
	b.Uint8(inIdx)
	b.Uint64(folderEID)
	b.Uint64(msgEID)
	return b.Bytes()
}

func appendMessageWithFlags(t *testing.T, dir string, fid int64, rawFlags int32) int64 {
	t.Helper()
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, st)
	info, err := st.AppendMessage(fid, []byte("From: a@hermex.test\r\nSubject: Draft\r\n\r\nhello\r\n"), time.Unix(1700000000, 0), 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.ModifyMessageProperties(info.ID, mapi.PropertyValues{{Tag: mapi.PrMessageFlags, Value: rawFlags}}); err != nil {
		t.Fatal(err)
	}
	return info.ID
}

func TestAbortSubmitStatesAndErrors(t *testing.T) {
	dir := provisionedDir(t)
	outbox := int64(mapi.PrivateFIDOutbox)
	inbox := int64(mapi.PrivateFIDInbox)
	submittedID := appendMessageWithFlags(t, dir, outbox, mapi.MsgFlagSubmitted|mapi.MsgFlagRead)
	unsentID := appendMessageWithFlags(t, dir, outbox, mapi.MsgFlagUnsent)

	sess := NewSession(dir, nil, "alice@hermex.test")
	defer sess.Close()
	logonH := dispatchOK(t, sess, logonRequest(0, 0x01), ropLogon, "Logon", 0xFFFFFFFF)[0]

	outboxEID := uint64(mapi.MakeEIDEx(1, uint64(outbox)))    // #nosec G115 -- test constant
	inboxEID := uint64(mapi.MakeEIDEx(1, uint64(inbox)))      // #nosec G115 -- test constant
	subEID := uint64(mapi.MakeEIDEx(1, uint64(submittedID)))  // #nosec G115 -- test id
	unsentEID := uint64(mapi.MakeEIDEx(1, uint64(unsentID)))  // #nosec G115 -- test id
	missingEID := uint64(mapi.MakeEIDEx(1, uint64(0x999999))) // #nosec G115 -- missing id

	// Submitted message becomes unsent with MsgFlagSubmitted cleared and returns ecSuccess.
	wantEC(t, dispatchOn(sess, buildAbortSubmitReq(0, outboxEID, subEID), logonH), ropAbortSubmit, ecSuccess, "AbortSubmit submitted")
	verifyPostAbortFlags(t, dir, submittedID)

	// Re-aborting an already unsent message returns ecNotInQueue.
	wantEC(t, dispatchOn(sess, buildAbortSubmitReq(0, outboxEID, subEID), logonH), ropAbortSubmit, ecNotInQueue, "AbortSubmit repeat")
	wantEC(t, dispatchOn(sess, buildAbortSubmitReq(0, outboxEID, unsentEID), logonH), ropAbortSubmit, ecNotInQueue, "AbortSubmit unsent")

	// Wrong folder or missing message returns ecNotFound.
	wantEC(t, dispatchOn(sess, buildAbortSubmitReq(0, inboxEID, unsentEID), logonH), ropAbortSubmit, ecNotFound, "AbortSubmit wrong folder")
	wantEC(t, dispatchOn(sess, buildAbortSubmitReq(0, outboxEID, missingEID), logonH), ropAbortSubmit, ecNotFound, "AbortSubmit missing")

	// Folder handle rejected with ecNotSupported.
	fh := dispatchOK(t, sess, buildOpenFolder(0, 1, outboxEID), ropOpenFolder, "OpenOutbox", logonH, 0xFFFFFFFF)[1]
	wantEC(t, dispatchOn(sess, buildAbortSubmitReq(0, outboxEID, unsentEID), fh), ropAbortSubmit, ecNotSupported, "AbortSubmit non-logon")

	verifyAbortSubmitAuthzAndPublic(t, dir, outboxEID, subEID)
}

func verifyPostAbortFlags(t *testing.T, dir string, msgID int64) {
	t.Helper()
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, st)
	props, err := st.GetMessageProperties(msgID, mapi.PrMessageFlags)
	if err != nil {
		t.Fatal(err)
	}
	v, ok := props.Get(mapi.PrMessageFlags)
	flags, okInt := v.(int32)
	if !ok || !okInt {
		t.Fatalf("missing PrMessageFlags after AbortSubmit: %v", props)
	}
	if flags&mapi.MsgFlagSubmitted != 0 {
		t.Fatalf("MsgFlagSubmitted remained set: %#x", flags)
	}
	if flags&mapi.MsgFlagUnsent == 0 {
		t.Fatalf("MsgFlagUnsent was not set: %#x", flags)
	}
}

func verifyAbortSubmitAuthzAndPublic(t *testing.T, ownerDir string, outboxEID, subEID uint64) {
	t.Helper()
	// Re-arm MsgFlagSubmitted on the target message for delegate authorization testing.
	appendOrResetSubmitted(t, ownerDir, subEID)

	st, err := objectstore.Open(ownerDir)
	if err != nil {
		t.Fatal(err)
	}
	err = st.ModifyPermissions(int64(mapi.PrivateFIDOutbox), false, []objectstore.PermissionChange{
		{Op: objectstore.PermAdd, Username: "bob@hermex.test", Rights: mapi.FrightsVisible | mapi.FrightsReadAny},
	})
	mustClose(t, st)
	if err != nil {
		t.Fatal(err)
	}

	bobSess, svc, bobDom := newPublicFolderFixture(t, "bob@hermex.test", false)
	if bobDom != "hermex.test" {
		t.Fatalf("bob domain = %q", bobDom)
	}
	bobSess.accounts = ropRouteResolver{
		sameScope: true,
		routes: map[string]struct {
			dir string
			hs  int
		}{
			"alice@hermex.test": {dir: ownerDir, hs: 1},
		},
	}
	// Delegate without FrightsEditAny is refused with ecAccessDenied.
	delH := dispatchOK(t, bobSess, delegateLogonRequest(0, 0x01, userDNFor("alice@hermex.test")),
		ropLogon, "DelegateLogon", 0xFFFFFFFF)[0]
	wantEC(t, dispatchOn(bobSess, buildAbortSubmitReq(0, outboxEID, subEID), delH),
		ropAbortSubmit, ecAccessDenied, "AbortSubmit delegate without EditAny")

	// Public logon rejects AbortSubmit with ecNotSupported.
	if svc == nil {
		t.Fatal("missing public folder service")
	}
	pubH := dispatchOK(t, bobSess, buildPublicLogonReq(0, 0x00, 0), ropLogon, "PubLogon", 0xFFFFFFFF)[0]
	wantEC(t, dispatchOn(bobSess, buildAbortSubmitReq(0, outboxEID, subEID), pubH),
		ropAbortSubmit, ecNotSupported, "AbortSubmit public logon")
}

func appendOrResetSubmitted(t *testing.T, dir string, msgEID uint64) {
	t.Helper()
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, st)
	// #nosec G115 -- EID global counter is non-negative test id
	mid := int64(mapi.EID(msgEID).GCValue())
	if err := st.ModifyMessageProperties(mid, mapi.PropertyValues{{Tag: mapi.PrMessageFlags, Value: int32(mapi.MsgFlagSubmitted)}}); err != nil {
		t.Fatal(err)
	}
}
