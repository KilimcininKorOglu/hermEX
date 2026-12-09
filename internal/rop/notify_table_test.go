package rop

import (
	"testing"
	"time"

	"hermex/internal/ext"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

// buildGetHierarchyTableFlags builds a RopGetHierarchyTable request carrying an
// explicit TableFlags byte.
func buildGetHierarchyTableFlags(inIdx, outIdx, tableFlags uint8) []byte {
	b := ext.NewPush(ext.FlagUTF16)
	b.Uint8(ropGetHierarchyTable)
	b.Uint8(0)
	b.Uint8(inIdx)
	b.Uint8(outIdx)
	b.Uint8(tableFlags)
	return b.Bytes()
}

// openInboxTable logs on, opens the Inbox and opens one table over it, returning
// the store and the table's handle.
func openInboxTable(t *testing.T, sess *Session, tableRop, tableFlags uint8) (*objectstore.Store, uint32) {
	t.Helper()
	logonH := dispatchOK(t, sess, logonRequest(0, 0x01), ropLogon, "Logon", 0xFFFFFFFF)[0]
	st := sess.get(logonH).store

	inboxEID := uint64(mapi.MakeEIDEx(1, mapi.PrivateFIDInbox))
	folderH := dispatchOK(t, sess, buildOpenFolder(0, 1, inboxEID), ropOpenFolder, "OpenFolder(Inbox)", logonH, 0xFFFFFFFF)[1]

	req := buildGetContentsTableFlags(0, 1, tableFlags)
	if tableRop == ropGetHierarchyTable {
		req = buildGetHierarchyTableFlags(0, 1, tableFlags)
	}
	h := dispatchOK(t, sess, req, tableRop, "Get*Table", folderH, 0xFFFFFFFF)
	return st, h[1]
}

// wantTableChanged reads one RopNotify off a wake-up response and asserts it is a
// whole-table TABLE_CHANGED addressed to the given table handle, with no trailing
// bytes.
func wantTableChanged(t *testing.T, resp []byte, tableH uint32) {
	t.Helper()
	p := ext.NewPull(resp, ext.FlagUTF16)
	if id := mustU8(t, p, "RopId"); id != ropNotify {
		t.Fatalf("RopId = %#x, want RopNotify %#x", id, ropNotify)
	}
	if got := mustU32(t, p, "NotificationHandle"); got != tableH {
		t.Errorf("NotificationHandle = %d, want the table handle %d", got, tableH)
	}
	mustU8(t, p, "LogonId")
	if nflags := mustU16(t, p, "nflags"); nflags != fnevTableModified {
		t.Errorf("nflags = %#x, want %#x (TABLE_MODIFIED alone)", nflags, fnevTableModified)
	}
	if ev := mustU16(t, p, "TableEvent"); ev != tableChanged {
		t.Errorf("TableEvent = %#x, want %#x (TABLE_CHANGED)", ev, tableChanged)
	}
	if p.Remaining() != 0 {
		t.Errorf("trailing bytes after the RopNotify: %d", p.Remaining())
	}
}

// TestContentsTableNotifiesOnNewMessage drives the table-notification path end to
// end and also verifies invalid folder handles are refused without mutating handles
// or emitting table notifications.
func TestContentsTableNotifiesOnNewMessage(t *testing.T) {
	sess := NewSession(provisionedDir(t), nil, "")
	defer sess.Close()

	badResp, badHandles := sess.Dispatch(buildGetContentsTableFlags(0, 1, 0), []uint32{0xFFFFFFFF, 0xFFFFFFFF})
	wantEC(t, badResp, ropGetContentsTable, ecError, "GetContentsTable(null folder)")
	if len(badHandles) != 2 || badHandles[1] != 0xFFFFFFFF {
		t.Errorf("refused GetContentsTable handles = %#x, want slot 1 unset", badHandles)
	}

	st, tableH := openInboxTable(t, sess, ropGetContentsTable, 0)

	if _, err := st.AppendMessage(int64(mapi.PrivateFIDInbox),
		[]byte("From: a@test\r\nSubject: x\r\n\r\nhi\r\n"), time.Unix(1700000000, 0), 0); err != nil {
		t.Fatalf("append: %v", err)
	}

	resp := dispatchOn(sess, nil)
	wantTableChanged(t, resp, tableH)

	// One change raises exactly one event: the baseline advanced with it.
	if resp2 := dispatchOn(sess, nil); len(resp2) != 0 {
		t.Errorf("second poll re-delivered %d bytes, want 0", len(resp2))
	}
}

// TestContentsTableNotifiesOnReadStateChange pins the half of the change signal
// the row count cannot carry: marking a message read moves only the modification counter.
func TestContentsTableNotifiesOnReadStateChange(t *testing.T) {
	sess := NewSession(provisionedDir(t), nil, "")
	defer sess.Close()

	st, tableH := openInboxTable(t, sess, ropGetContentsTable, 0)
	info, err := st.AppendMessage(int64(mapi.PrivateFIDInbox),
		[]byte("From: a@test\r\nSubject: x\r\n\r\nhi\r\n"), time.Unix(1700000000, 0), 0)
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	if resp := dispatchOn(sess, nil); len(resp) == 0 {
		t.Fatal("the create raised no event, the read-state assertion below would be vacuous")
	}

	if err := st.SetMessageReadState(info.ID, true); err != nil {
		t.Fatalf("set read state: %v", err)
	}
	resp := dispatchOn(sess, nil)
	wantTableChanged(t, resp, tableH)
}

// TestHierarchyTableNotifiesOnNewChildFolder checks hierarchy table notifications
// and refuses GetHierarchyTable on a null folder handle.
func TestHierarchyTableNotifiesOnNewChildFolder(t *testing.T) {
	sess := NewSession(provisionedDir(t), nil, "")
	defer sess.Close()

	badResp, badHandles := sess.Dispatch(buildGetHierarchyTableFlags(0, 1, 0), []uint32{0xFFFFFFFF, 0xFFFFFFFF})
	wantEC(t, badResp, ropGetHierarchyTable, ecError, "GetHierarchyTable(null folder)")
	if len(badHandles) != 2 || badHandles[1] != 0xFFFFFFFF {
		t.Errorf("refused GetHierarchyTable handles = %#x, want slot 1 unset", badHandles)
	}

	st, tableH := openInboxTable(t, sess, ropGetHierarchyTable, 0)

	inbox := int64(mapi.PrivateFIDInbox)
	if _, err := st.CreateFolder(&inbox, "Project"); err != nil {
		t.Fatalf("create folder: %v", err)
	}

	resp := dispatchOn(sess, nil)
	wantTableChanged(t, resp, tableH)
}

// TestTableNotificationsHonorNoNotifications proves the NoNotifications TableFlags
// bit suppresses change events on that table.
func TestTableNotificationsHonorNoNotifications(t *testing.T) {
	sess := NewSession(provisionedDir(t), nil, "")
	defer sess.Close()

	st, tableH := openInboxTable(t, sess, ropGetContentsTable, tableFlagNoNotifications)
	if sess.get(tableH) == nil {
		t.Fatal("NoNotifications table handle missing from session")
	}

	if _, err := st.AppendMessage(int64(mapi.PrivateFIDInbox),
		[]byte("From: a@test\r\nSubject: x\r\n\r\nhi\r\n"), time.Unix(1700000000, 0), 0); err != nil {
		t.Fatalf("append: %v", err)
	}

	if resp := dispatchOn(sess, nil); len(resp) != 0 {
		t.Errorf("a table opened with NoNotifications delivered %d bytes, want 0", len(resp))
	}
}

// TestTableNotificationIsNotSentForAnUnchangedFolder pins the baseline contract at
// both ends.
func TestTableNotificationIsNotSentForAnUnchangedFolder(t *testing.T) {
	sess := NewSession(provisionedDir(t), nil, "")
	defer sess.Close()

	logonH := dispatchOK(t, sess, logonRequest(0, 0x01), ropLogon, "Logon", 0xFFFFFFFF)[0]
	st := sess.get(logonH).store
	if _, err := st.AppendMessage(int64(mapi.PrivateFIDInbox),
		[]byte("From: a@test\r\nSubject: x\r\n\r\nhi\r\n"), time.Unix(1700000000, 0), 0); err != nil {
		t.Fatalf("append: %v", err)
	}

	inboxEID := uint64(mapi.MakeEIDEx(1, mapi.PrivateFIDInbox))
	folderH := dispatchOK(t, sess, buildOpenFolder(0, 1, inboxEID), ropOpenFolder, "OpenFolder(Inbox)", logonH, 0xFFFFFFFF)[1]
	// RopId(1) + HandleIndex(1) + ReturnValue(4) + RowCount(4).
	const getTableReplyLen = 10
	openResp := dispatchOn(sess, buildGetContentsTableFlags(0, 1, 0), folderH, 0xFFFFFFFF)
	ropOK(t, openResp, ropGetContentsTable, "GetContentsTable")
	if len(openResp) != getTableReplyLen {
		t.Errorf("GetContentsTable response = %d bytes, want %d (the reply alone, no RopNotify)",
			len(openResp), getTableReplyLen)
	}

	if resp := dispatchOn(sess, nil); len(resp) != 0 {
		t.Errorf("an unchanged folder delivered %d bytes, want 0", len(resp))
	}
}

func TestTableRowEventsHierarchyAndBulkFallback(t *testing.T) {
	dir := provisionedDir(t)
	sess := NewSession(dir, nil, "")
	defer sess.Close()
	cols := []mapi.PropTag{mapi.PrSubject, mapi.PrMid}
	st, tableH := openInboxTable(t, sess, ropGetContentsTable, 0)
	setContentsColumns(t, sess, tableH, cols)

	// Adding two messages emits TABLE_ROW_ADDED with InsertAfterRow pointing cleanly.
	firstInfo, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte("From: a@test\r\nSubject: First\r\n\r\nhi\r\n"), time.Unix(1700000000, 0), 0)
	if err != nil {
		t.Fatal(err)
	}
	wantRowNotify(t, dispatchOn(sess, nil), tableH, tableRowAdded, firstInfo.ID, cols, "First")

	// Deleting the message emits TABLE_ROW_DELETED.
	if err := st.DeleteMessage(int64(mapi.PrivateFIDInbox), firstInfo.UID); err != nil {
		t.Fatal(err)
	}
	wantRowDeletedNotify(t, dispatchOn(sess, nil), tableH, firstInfo.ID)

	// Delivering >32 messages at once falls back to single TABLE_CHANGED.
	for i := range 34 {
		msg := []byte("From: a@test\r\nSubject: Bulk\r\n\r\nhi\r\n")
		infoBulk, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), msg, time.Unix(1700000000+int64(i), 0), 0)
		if err != nil || infoBulk.ID <= 0 {
			t.Fatalf("AppendMessage(%d) = (%+v, %v)", i, infoBulk, err)
		}
	}
	wantTableChanged(t, dispatchOn(sess, nil), tableH)

	// Hierarchy table with columns emits TABLE_ROW_ADDED without nfByMessage.
	hCols := []mapi.PropTag{mapi.PrDisplayName}
	stHier, hierH := openInboxTable(t, sess, ropGetHierarchyTable, 0)
	if stHier == nil {
		t.Fatal("nil store from openInboxTable")
	}
	setContentsColumns(t, sess, hierH, hCols)
	inbox := int64(mapi.PrivateFIDInbox)
	subFID, err := st.CreateFolder(&inbox, "Sub")
	if err != nil {
		t.Fatal(err)
	}
	wantHierarchyRowAdded(t, dispatchOn(sess, nil), hierH, subFID)
}

func wantRowDeletedNotify(t *testing.T, resp []byte, tableH uint32, wantMID int64) {
	t.Helper()
	p := ext.NewPull(resp, ext.FlagUTF16)
	wantEqual(t, mustU8(t, p, "RopId"), ropNotify, "RopId")
	wantEqual(t, mustU32(t, p, "Handle"), tableH, "Handle")
	mustU8(t, p, "LogonId")
	wantEqual(t, mustU16(t, p, "Flags"), fnevTableModified|nfByMessage, "Flags")
	wantEqual(t, mustU16(t, p, "TableEvent"), tableRowDeleted, "TableEvent")
	mustU64(t, p, "RowFolderID")
	wantEqual(t, mustU64(t, p, "RowMessageID"), uint64(midEID(wantMID)), "RowMessageID")
	mustU32(t, p, "RowInstance")
	wantEqual(t, p.Remaining(), 0, "trailing delete bytes")
}

func wantHierarchyRowAdded(t *testing.T, resp []byte, hierH uint32, wantFID int64) {
	t.Helper()
	p := ext.NewPull(resp, ext.FlagUTF16)
	wantEqual(t, mustU8(t, p, "RopId"), ropNotify, "RopId")
	wantEqual(t, mustU32(t, p, "Handle"), hierH, "Handle")
	mustU8(t, p, "LogonId")
	wantEqual(t, mustU16(t, p, "Flags"), fnevTableModified, "Flags")
	wantEqual(t, mustU16(t, p, "TableEvent"), tableRowAdded, "TableEvent")
	// #nosec G115 -- store folder id is non-negative
	wantFIDWire := uint64(mapi.MakeEIDEx(1, uint64(wantFID)))
	wantEqual(t, mustU64(t, p, "RowFolderID"), wantFIDWire, "RowFolderID")
	mustU64(t, p, "InsertAfterFolderID")
	rowData, err := p.BinShort()
	if err != nil || len(rowData) == 0 {
		t.Fatalf("Hierarchy RowData len=%d err=%v", len(rowData), err)
	}
	wantEqual(t, p.Remaining(), 0, "trailing hierarchy bytes")
}

func TestDelegateNotifySuppressesPrivateItems(t *testing.T) {
	ownerDir := provisionedDir(t)
	st, err := objectstore.Open(ownerDir)
	if err != nil {
		t.Fatal(err)
	}
	err = st.ModifyPermissions(int64(mapi.PrivateFIDInbox), false, []objectstore.PermissionChange{
		{Op: objectstore.PermAdd, Username: "bob@hermex.test", Rights: mapi.FrightsVisible | mapi.FrightsReadAny},
	})
	mustClose(t, st)
	if err != nil {
		t.Fatal(err)
	}

	accts := ropRouteResolver{
		sameScope: true,
		routes: map[string]struct {
			dir string
			hs  int
		}{
			"alice@hermex.test": {dir: ownerDir, hs: 1},
		},
	}
	bobSess := NewSession(provisionedDir(t), accts, "bob@hermex.test")
	defer bobSess.Close()
	delH := dispatchOK(t, bobSess, delegateLogonRequest(0, 0x01, userDNFor("alice@hermex.test")), ropLogon, "DelLogon", 0xFFFFFFFF)[0]

	reg := ext.NewPush(ext.FlagUTF16)
	reg.Uint8(ropRegisterNotification)
	reg.Uint8(0)
	reg.Uint8(0)
	reg.Uint8(1)
	reg.Uint8(0x04) // fnevObjectCreated
	reg.Uint8(0)
	reg.Uint8(0)
	reg.Uint64(uint64(mapi.MakeEIDEx(1, mapi.PrivateFIDInbox)))
	reg.Uint64(0)
	dispatchOK(t, bobSess, reg.Bytes(), ropRegisterNotification, "RegisterInbox", delH, 0xFFFFFFFF)

	// Append a private item into Alice's Inbox: Bob must not get notified.
	stPriv, err := objectstore.Open(ownerDir)
	if err != nil {
		t.Fatal(err)
	}
	privInfo, err := stPriv.AppendMessage(int64(mapi.PrivateFIDInbox), []byte("From: a@test\r\nSubject: Private\r\n\r\nhi\r\n"), time.Unix(1700000100, 0), 0)
	if err != nil {
		mustClose(t, stPriv)
		t.Fatal(err)
	}
	if err := stPriv.ModifyMessageProperties(privInfo.ID, mapi.PropertyValues{{Tag: mapi.PrSensitivity, Value: int32(2)}}); err != nil {
		mustClose(t, stPriv)
		t.Fatal(err)
	}
	mustClose(t, stPriv)

	if resp := dispatchOn(bobSess, nil); len(resp) != 0 {
		t.Fatalf("delegate without ViewPrivateItems received %d notify bytes for private message", len(resp))
	}
}

func runTableRowModifiedAfterFilterClear(t *testing.T, useReset bool) {
	t.Helper()
	dir := provisionedDir(t)
	sess := NewSession(dir, nil, "")
	defer sess.Close()

	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	alphaInfo, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte("From: a@test\r\nSubject: Alpha\r\n\r\nhi\r\n"), time.Unix(1700000001, 0), 0)
	if err != nil {
		mustClose(t, st)
		t.Fatal(err)
	}
	if _, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte("From: a@test\r\nSubject: Beta\r\n\r\nhi\r\n"), time.Unix(1700000002, 0), 0); err != nil {
		mustClose(t, st)
		t.Fatal(err)
	}
	mustClose(t, st)

	stOpen, tableH := openInboxTable(t, sess, ropGetContentsTable, 0)
	cols := []mapi.PropTag{mapi.PrSubject, mapi.PrMid}
	setContentsColumns(t, sess, tableH, cols)

	mustDispatchOK(t, sess, buildRestrict(0, propEq(mapi.PrSubject, "Beta")), []uint32{tableH}, ropRestrict)
	if useReset {
		mustDispatchOK(t, sess, buildResetTable(0), []uint32{tableH}, ropResetTable)
		setContentsColumns(t, sess, tableH, cols)
	} else {
		mustDispatchOK(t, sess, buildRestrict(0, nil), []uint32{tableH}, ropRestrict)
	}

	if err := stOpen.ModifyMessageProperties(alphaInfo.ID, mapi.PropertyValues{{Tag: mapi.PrSubject, Value: "Alpha-Edited"}}); err != nil {
		t.Fatal(err)
	}
	wantRowNotify(t, dispatchOn(sess, nil), tableH, tableRowModified, alphaInfo.ID, cols, "Alpha-Edited")
}

func TestTableRowModifiedAfterClearingRestriction(t *testing.T) {
	runTableRowModifiedAfterFilterClear(t, false)
}

func TestTableRowModifiedAfterResetTable(t *testing.T) {
	runTableRowModifiedAfterFilterClear(t, true)
}
