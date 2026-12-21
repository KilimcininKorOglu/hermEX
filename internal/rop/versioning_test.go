package rop

import (
	"testing"

	"hermex/internal/ext"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func TestSaveOpenedMessageReturnsObjectModifiedOnStaleCN(t *testing.T) {
	t.Cleanup(func() { objectstore.RegisterItemVersionResolver(nil) })
	objectstore.RegisterItemVersionResolver(func(string) objectstore.ItemVersionPolicy {
		return objectstore.ItemVersionPolicy{
			Enabled:             true,
			IncludePersonal:     true,
			RequireLock:         true,
			MaxRevisionsPerItem: 10,
			RetentionDays:       30,
		}
	})

	dir := provisionedDir(t)
	inboxEID := uint64(mapi.MakeEIDEx(1, mapi.PrivateFIDInbox))
	sess := NewSession(dir, nil, "")
	defer sess.Close()
	logonH := dispatchOK(t, sess, logonRequest(0, 0x01), ropLogon, "Logon", 0xFFFFFFFF)[0]

	msgID := createMAPIContact(t, sess, logonH, inboxEID)
	openH := openMAPIMessageForWrite(t, sess, logonH, inboxEID, msgID)
	ropOK(t, dispatchOn(sess, buildSetProperties(0, mapi.PropertyValues{
		{Tag: mapi.PrDisplayName, Value: "MAPI Edit"},
	}), openH), ropSetProperties, "SetProperties open")

	bumpStoreContactCN(t, dir, msgID)
	assertSaveReturnsObjectModified(t, sess, logonH, openH)
}

func createMAPIContact(t *testing.T, sess *Session, logonH uint32, inboxEID uint64) uint64 {
	t.Helper()
	cm, h := sess.Dispatch(buildCreateMessage(0, 1, inboxEID), []uint32{logonH, 0xFFFFFFFF})
	ropOK(t, cm, ropCreateMessage, "CreateMessage")
	msgH := h[1]
	ropOK(t, dispatchOn(sess, buildSetProperties(0, mapi.PropertyValues{
		{Tag: mapi.PrMessageClass, Value: "IPM.Contact"},
		{Tag: mapi.PrDisplayName, Value: "Shared Vendor"},
	}), msgH), ropSetProperties, "SetProperties")
	scPull := ropOK(t, dispatchOn(sess, buildSaveChangesMessage(0, 1), logonH, msgH), ropSaveChangesMessage, "SaveChangesMessage")
	echoIdx, eIdx := scPull.Uint8()
	msgID, err := scPull.Uint64()
	if eIdx != nil || echoIdx != 1 || err != nil {
		t.Fatalf("parse save changes response: idx=%d eIdx=%v err=%v", echoIdx, eIdx, err)
	}
	return msgID
}

func openMAPIMessageForWrite(t *testing.T, sess *Session, logonH uint32, inboxEID, msgID uint64) uint32 {
	t.Helper()
	openReq := ext.NewPush(ext.FlagUTF16)
	openReq.Uint8(ropOpenMessage)
	openReq.Uint8(0)
	openReq.Uint8(0)
	openReq.Uint8(1)
	openReq.Uint16(1252)
	openReq.Uint64(inboxEID)
	openReq.Uint8(0x01)
	openReq.Uint64(msgID)
	om, oh := sess.Dispatch(openReq.Bytes(), []uint32{logonH, 0xFFFFFFFF})
	ropOK(t, om, ropOpenMessage, "OpenMessage")
	return oh[1]
}

func bumpStoreContactCN(t *testing.T, dir string, msgID uint64) {
	t.Helper()
	extSt, err := objectstore.OpenExisting(dir)
	if err != nil {
		t.Fatalf("open concurrent store: %v", err)
	}
	defer func() {
		if cErr := extSt.Close(); cErr != nil {
			t.Fatalf("close concurrent store: %v", cErr)
		}
	}()
	if err := extSt.SetMessageProperties(int64(mapi.EID(msgID).GCValue()), mapi.PropertyValues{
		{Tag: mapi.PrDisplayName, Value: "Concurrent Edit"},
	}); err != nil {
		t.Fatalf("concurrent edit: %v", err)
	}
}

func assertSaveReturnsObjectModified(t *testing.T, sess *Session, logonH, openH uint32) {
	t.Helper()
	saveResp := dispatchOn(sess, buildSaveChangesMessage(0, 1), logonH, openH)
	sp := ext.NewPull(saveResp, ext.FlagUTF16)
	ropID, e1 := sp.Uint8()
	hidx, e2 := sp.Uint8()
	rv, e3 := sp.Uint32()
	if e1 != nil || e2 != nil || e3 != nil || ropID != ropSaveChangesMessage || hidx != 0 {
		t.Fatalf("unexpected SaveChanges response header: rop=%d hidx=%d errs=%v,%v,%v", ropID, hidx, e1, e2, e3)
	}
	if rv != ecObjectModified {
		t.Fatalf("SaveChanges return value = 0x%x, want ecObjectModified (0x%x)", rv, ecObjectModified)
	}
}
