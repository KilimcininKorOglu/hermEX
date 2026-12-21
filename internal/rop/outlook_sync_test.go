package rop

import (
	"bytes"
	"errors"
	"testing"

	"hermex/internal/ext"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcfg"
)

func buildOpenStreamReq(inIdx, outIdx uint8, tag mapi.PropTag, mode uint8) []byte {
	b := ext.NewPush(ext.FlagUTF16)
	b.Uint8(ropOpenStream)
	b.Uint8(0)
	b.Uint8(inIdx)
	b.Uint8(outIdx)
	b.Uint32(uint32(tag))
	b.Uint8(mode)
	return b.Bytes()
}

func buildWriteStreamReq(inIdx uint8, data []byte) []byte {
	b := ext.NewPush(ext.FlagUTF16)
	b.Uint8(ropWriteStream)
	b.Uint8(0)
	b.Uint8(inIdx)
	if err := b.BinShort(data); err != nil {
		panic(err)
	}
	return b.Bytes()
}

func buildCommitStreamReq(inIdx uint8) []byte {
	b := ext.NewPush(ext.FlagUTF16)
	b.Uint8(ropCommitStream)
	b.Uint8(0)
	b.Uint8(inIdx)
	return b.Bytes()
}

func buildRegisterNotifyReq(inIdx, outIdx, ntypes, whole uint8, fid uint64) []byte {
	b := ext.NewPush(ext.FlagUTF16)
	b.Uint8(ropRegisterNotification)
	b.Uint8(0)
	b.Uint8(inIdx)
	b.Uint8(outIdx)
	b.Uint8(ntypes)
	b.Uint8(0)
	b.Uint8(whole)
	if whole == 0 {
		b.Uint64(fid)
		b.Uint64(0)
	}
	return b.Bytes()
}

func TestAssociatedContentsTableAndEmptyFolder(t *testing.T) {
	dir := provisionedDir(t)
	sess := NewSession(dir, nil, "")
	t.Cleanup(sess.Close)
	logonH := dispatchOK(t, sess, logonRequest(0, 0x01), ropLogon, "Logon", 0xFFFFFFFF)[0]
	calH := dispatchOK(t, sess, buildOpenFolder(0, 1, uint64(mapi.MakeEIDEx(1, mapi.PrivateFIDCalendar))), ropOpenFolder, "OpenFolder(Calendar)", logonH, 0xFFFFFFFF)[1]

	msgH := dispatchOK(t, sess, buildCreateMessageAssoc(0, 1, uint64(mapi.MakeEIDEx(1, mapi.PrivateFIDCalendar))), ropCreateMessage, "CreateMessage(assoc)", calH, 0xFFFFFFFF)[1]
	dispatchOK(t, sess, buildSetProperties(0, mapi.PropertyValues{
		{Tag: mapi.PrMessageClass, Value: oxcfg.CategoryListClass},
		{Tag: mapi.PrSubject, Value: oxcfg.CategoryListClass},
	}), ropSetProperties, "SetProperties(assoc)", msgH)
	ropOK(t, dispatchOn(sess, buildSaveChangesMessage(0, 1), calH, msgH), ropSaveChangesMessage, "SaveChanges(assoc)")

	if n := rowCount(t, sess, buildGetContentsTableFlags(0, 1, 0), calH, "normal table"); n != 0 {
		t.Fatalf("normal contents table count = %d, want 0", n)
	}
	if n := rowCount(t, sess, buildGetContentsTableFlags(0, 1, tableFlagAssociated), calH, "associated table"); n != 1 {
		t.Fatalf("associated contents table count = %d, want 1", n)
	}

	emptyKeep := ext.NewPush(ext.FlagUTF16)
	emptyKeep.Uint8(ropEmptyFolder)
	emptyKeep.Uint8(0)
	emptyKeep.Uint8(0)
	emptyKeep.Uint8(0) // WantAsynchronous
	emptyKeep.Uint8(0) // WantDeleteAssociated = 0
	ropOK(t, dispatchOn(sess, emptyKeep.Bytes(), calH), ropEmptyFolder, "EmptyFolder(keep assoc)")
	if n := rowCount(t, sess, buildGetContentsTableFlags(0, 1, tableFlagAssociated), calH, "assoc after keep"); n != 1 {
		t.Fatalf("assoc count after WantDeleteAssociated=0 = %d, want 1", n)
	}

	emptyDrop := ext.NewPush(ext.FlagUTF16)
	emptyDrop.Uint8(ropEmptyFolder)
	emptyDrop.Uint8(0)
	emptyDrop.Uint8(0)
	emptyDrop.Uint8(0)
	emptyDrop.Uint8(1) // WantDeleteAssociated = 1
	ropOK(t, dispatchOn(sess, emptyDrop.Bytes(), calH), ropEmptyFolder, "EmptyFolder(drop assoc)")
	if n := rowCount(t, sess, buildGetContentsTableFlags(0, 1, tableFlagAssociated), calH, "assoc after drop"); n != 0 {
		t.Fatalf("assoc count after WantDeleteAssociated=1 = %d, want 0", n)
	}
}

func TestFolderAndStorePropertiesStreamAndProtection(t *testing.T) {
	dir := provisionedDir(t)
	sess := NewSession(dir, nil, "")
	t.Cleanup(sess.Close)
	logonH := dispatchOK(t, sess, logonRequest(0, 0x01), ropLogon, "Logon", 0xFFFFFFFF)[0]
	finderH := openFinder(t, sess, logonH)

	assertProtectedStorePropsDenied(t, sess, logonH)
	assertFolderExtendedFlagsStream(t, sess, logonH, finderH)
	assertStoreAdditionalRenEntryIDs(t, sess, logonH)
	assertDelegateStoreWriteDenied(t, dir)
}

func assertProtectedStorePropsDenied(t *testing.T, sess *Session, logonH uint32) {
	t.Helper()
	wantEC(t, dispatchOn(sess, buildSetProperties(0, mapi.PropertyValues{
		{Tag: mapi.PrAbDelegates, Value: `["evil@example.com"]`},
	}), logonH), ropSetProperties, ecAccessDenied, "protected store SetProperties")
	wantEC(t, dispatchOn(sess, buildDeletePropsOp(ropDeleteProperties, 0, []mapi.PropTag{mapi.PrProhibitReceiveQuota}), logonH),
		ropDeleteProperties, ecAccessDenied, "protected store DeleteProperties")
	wantEC(t, mustDispatch(sess, buildOpenStreamReq(0, 1, mapi.PrWebmailSettings, 0x01), logonH, 0xFFFFFFFF),
		ropOpenStream, ecAccessDenied, "protected store OpenStream")
}

func assertFolderExtendedFlagsStream(t *testing.T, sess *Session, logonH, finderH uint32) {
	t.Helper()
	wantFlags := []byte{0x01, 0x04, 0x02, 0x00, 0x00, 0x00}
	streamH := dispatchOK(t, sess, buildOpenStreamReq(0, 1, mapi.PrExtendedFolderFlags, 0x01), ropOpenStream, "OpenStream(folder)", finderH, 0xFFFFFFFF)[1]
	dispatchOK(t, sess, buildWriteStreamReq(0, wantFlags), ropWriteStream, "WriteStream(folder)", streamH)
	dispatchOK(t, sess, buildCommitStreamReq(0), ropCommitStream, "CommitStream(folder)", streamH)
	st := sess.get(logonH).store
	fp, err := st.GetFolderProperties(int64(mapi.PrivateFIDFinder), mapi.PrExtendedFolderFlags)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := fp.Get(mapi.PrExtendedFolderFlags); !ok || !bytes.Equal(v.([]byte), wantFlags) {
		t.Fatalf("folder ExtendedFolderFlags = (%v, %v), want %x", v, ok, wantFlags)
	}
}

func assertStoreAdditionalRenEntryIDs(t *testing.T, sess *Session, logonH uint32) {
	t.Helper()
	st := sess.get(logonH).store
	qsFID, err := st.EnsureQuickStepFolder()
	if err != nil {
		t.Fatal(err)
	}
	storeP, err := storeProps(st, []mapi.PropTag{mapi.PrAdditionalRenEntryIdsEx}, sess.logonIdentityFor(""))
	if err != nil {
		t.Fatal(err)
	}
	renRaw, ok := storeP.Get(mapi.PrAdditionalRenEntryIdsEx)
	if !ok {
		t.Fatal("PrAdditionalRenEntryIdsEx missing from storeProps")
	}
	blocks, err := oxcfg.DecodeAdditionalRenEntryIdsEx(renRaw.([]byte))
	if err != nil {
		t.Fatal(err)
	}
	eid, ok := oxcfg.FindAdditionalRenEntryID(blocks, oxcfg.RenPersistCombinedActions)
	if !ok {
		t.Fatal("RSF_PID_COMBINED_ACTIONS missing")
	}
	if gotFID, parsed := st.ParseFolderLongTermEntryID(eid); !parsed || gotFID != qsFID {
		t.Fatalf("resolved QuickStep FID = (%d, %v), want %d", gotFID, parsed, qsFID)
	}
}

func assertDelegateStoreWriteDenied(t *testing.T, dir string) {
	t.Helper()
	const delegate = "delegate@hermex.test"
	delSess, delLogonH := delegateLogon(t, dir, delegate)
	defer delSess.Close()
	wantEC(t, dispatchOn(delSess, buildSetProperties(0, mapi.PropertyValues{
		{Tag: mapi.PrComment, Value: "denied"},
	}), delLogonH), ropSetProperties, ecAccessDenied, "delegate store SetProperties")
}

func TestSetSearchCriteriaQueuesSearchComplete(t *testing.T) {
	dir := provisionedDir(t)
	sess, finderH := ownerFinder(t, dir)
	sfID, sfH := createSearchFolderROP(t, sess, finderH, "Alerts")
	wantFID := uint64(mapi.MakeEIDEx(1, uint64(sfID)))
	subH := dispatchOK(t, sess, buildRegisterNotifyReq(0, 1, uint8(fnevSearchComplete), 0, wantFID),
		ropRegisterNotification, "RegisterNotification", sfH, 0xFFFFFFFF)[1]
	res := objectstore.RuleSubjectContains("alert")
	resp := mustDispatch(sess, toROPRequest(ropSetSearchCriteria, 0, setCriteriaBody(t, &res, folderEIDs(int64(mapi.PrivateFIDInbox)), mapi.SearchRestart)), sfH, 0xFFFFFFFF)
	ropOK(t, resp, ropSetSearchCriteria, "SetSearchCriteria")
	assertTrailingSearchComplete(t, resp, subH, sess.logonID, wantFID)
}

func assertTrailingSearchComplete(t *testing.T, resp []byte, wantSub uint32, wantLogon uint8, wantFID uint64) {
	t.Helper()
	if len(resp) <= 6 {
		t.Fatalf("expected RopNotify trailing SetSearchCriteria reply, got %d bytes", len(resp))
	}
	p := ext.NewPull(resp[6:], ext.FlagUTF16)
	ropID, e1 := p.Uint8()
	handle, e2 := p.Uint32()
	logonID, e3 := p.Uint8()
	flags, e4 := p.Uint16()
	gotFID, e5 := p.Uint64()
	if err := errors.Join(e1, e2, e3, e4, e5); err != nil {
		t.Fatalf("failed to parse trailing RopNotify: %v", err)
	}
	if ropID != ropNotify || handle != wantSub || logonID != wantLogon {
		t.Fatalf("RopNotify header mismatch: id=%#x handle=%d(want %d) logon=%d(want %d)", ropID, handle, wantSub, logonID, wantLogon)
	}
	if flags&fnevSearchComplete == 0 || gotFID != wantFID {
		t.Fatalf("RopNotify payload mismatch: flags=%#x fid=%#x(want %#x)", flags, gotFID, wantFID)
	}
}
