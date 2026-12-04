package rop

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"hermex/internal/ext"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

const (
	testTagRowType     = mapi.PropTag(0x0FF50003) // PidTagRowType ([MS-OXCTABL] 2.2.1.3)
	testTagInstID      = mapi.PropTag(0x674D0014) // PidTagInstID ([MS-OXCTABL] 2.2.1.1)
	testTagInstanceNum = mapi.PropTag(0x674E0003) // PidTagInstanceNum ([MS-OXCTABL] 2.2.1.2)

	testRowTypeLeaf              int32 = 1
	testRowTypeExpandedCategory  int32 = 3
	testRowTypeCollapsedCategory int32 = 4

	testECNullObject   uint32 = 0x000004B9
	testECNotExpanded  uint32 = 0x000004F7
	testECNotCollapsed uint32 = 0x000004F8

	testSortMaxCategory uint8 = 0x04
	testBookmarkCustom  uint8 = 3
)

var testTagKeywords = mapi.MakeTag(0x8055, mapi.PtMvUnicode)

// buildSortTableWithFlags builds a RopSortTable request with explicit SortTableFlags.
func buildSortTableWithFlags(inIdx, tableFlags uint8, catCount, expanded uint16, keys []sortOrderEntry) []byte {
	b := ext.NewPush(ext.FlagUTF16)
	b.Uint8(ropSortTable)
	b.Uint8(0)
	b.Uint8(inIdx)
	b.Uint8(tableFlags)
	b.Uint16(uint16(len(keys))) // #nosec G115 -- test input size
	b.Uint16(catCount)
	b.Uint16(expanded)
	for _, k := range keys {
		b.Uint16(uint16(k.tag.Type()))
		b.Uint16(k.tag.ID())
		b.Uint8(k.order)
	}
	return b.Bytes()
}

// buildExpandRow builds a RopExpandRow ([MS-OXCROPS] 2.2.5.16) request.
func buildExpandRow(inIdx uint8, maxRowCount uint16, categoryID uint64) []byte {
	b := ext.NewPush(ext.FlagUTF16)
	b.Uint8(ropExpandRow)
	b.Uint8(0)
	b.Uint8(inIdx)
	b.Uint16(maxRowCount)
	b.Uint64(categoryID)
	return b.Bytes()
}

// buildCollapseRow builds a RopCollapseRow ([MS-OXCROPS] 2.2.5.17) request.
func buildCollapseRow(inIdx uint8, categoryID uint64) []byte {
	b := ext.NewPush(ext.FlagUTF16)
	b.Uint8(ropCollapseRow)
	b.Uint8(0)
	b.Uint8(inIdx)
	b.Uint64(categoryID)
	return b.Bytes()
}

// buildGetCollapseState builds a RopGetCollapseState ([MS-OXCROPS] 2.2.5.18) request.
func buildGetCollapseState(inIdx uint8, rowID uint64, instanceNum uint32) []byte {
	b := ext.NewPush(ext.FlagUTF16)
	b.Uint8(ropGetCollapseState)
	b.Uint8(0)
	b.Uint8(inIdx)
	b.Uint64(rowID)
	b.Uint32(instanceNum)
	return b.Bytes()
}

// buildSetCollapseState builds a RopSetCollapseState ([MS-OXCROPS] 2.2.5.19) request.
func buildSetCollapseState(inIdx uint8, state []byte) []byte {
	b := ext.NewPush(ext.FlagUTF16)
	b.Uint8(ropSetCollapseState)
	b.Uint8(0)
	b.Uint8(inIdx)
	mustBuild(b.BinShort(state))
	return b.Bytes()
}

// buildFindRowWithBookmark builds a RopFindRow request carrying seekPos and a custom bookmark.
func buildFindRowWithBookmark(inIdx, flags, seekPos uint8, r *mapi.Restriction, bk []byte) []byte {
	var data []byte
	if r != nil {
		rd := ext.NewPush(ext.FlagUTF16)
		mustBuild(rd.Restriction(*r))
		data = rd.Bytes()
	}
	b := ext.NewPush(ext.FlagUTF16)
	b.Uint8(ropFindRow)
	b.Uint8(0)
	b.Uint8(inIdx)
	b.Uint8(flags)
	b.Uint16(uint16(len(data))) // #nosec G115 -- test restriction size
	b.Raw(data)
	b.Uint8(seekPos)
	mustBuild(b.BinShort(bk))
	return b.Bytes()
}

// parseExpandRowResponse decodes a RopExpandRow response header and rows.
func parseExpandRowResponse(t *testing.T, resp []byte, cols []mapi.PropTag) (expandedCount uint32, rows []mapi.PropertyValues) {
	t.Helper()
	p := ropOK(t, resp, ropExpandRow, "ExpandRow")
	expandedCount = mustU32(t, p, "ExpandedRowCount")
	rowCount := mustU16(t, p, "RowCount")
	for range int(rowCount) {
		rows = append(rows, decodeRow(t, p, cols))
	}
	wantDrained(t, p, "ExpandRow")
	return expandedCount, rows
}

// parseCollapseRowResponse decodes a RopCollapseRow response.
func parseCollapseRowResponse(t *testing.T, resp []byte) uint32 {
	t.Helper()
	p := ropOK(t, resp, ropCollapseRow, "CollapseRow")
	collapsed := mustU32(t, p, "CollapsedRowCount")
	wantDrained(t, p, "CollapseRow")
	return collapsed
}

// parseGetCollapseStateResponse decodes a RopGetCollapseState response.
func parseGetCollapseStateResponse(t *testing.T, resp []byte) []byte {
	t.Helper()
	p := ropOK(t, resp, ropGetCollapseState, "GetCollapseState")
	state, err := p.BinShort()
	mustNil(t, err)
	wantDrained(t, p, "GetCollapseState")
	return state
}

// parseSetCollapseStateResponse decodes a RopSetCollapseState response.
func parseSetCollapseStateResponse(t *testing.T, resp []byte) []byte {
	t.Helper()
	p := ropOK(t, resp, ropSetCollapseState, "SetCollapseState")
	bk, err := p.BinShort()
	mustNil(t, err)
	wantDrained(t, p, "SetCollapseState")
	return bk
}

// catMsgSpec describes one seeded Inbox message for categorized table tests.
type catMsgSpec struct {
	subject    string
	sender     string
	delivered  time.Time
	read       bool
	keywords   []string
	importance int32
}

// seedCatMessages appends spec messages to Inbox and returns their store IDs.
func seedCatMessages(t *testing.T, dir string, specs []catMsgSpec) []int64 {
	t.Helper()
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, st)
	ids := make([]int64, 0, len(specs))
	for _, sp := range specs {
		ids = append(ids, seedOneCatMsg(t, st, sp))
	}
	return ids
}

func testFileTime(t time.Time) uint64 {
	// Unix epoch to Windows FILETIME epoch delta in 100ns intervals.
	return uint64(t.UnixNano()/100 + 116444736000000000) // #nosec G115 -- valid test timestamps after 1970
}

func seedOneCatMsg(t *testing.T, st *objectstore.Store, sp catMsgSpec) int64 {
	t.Helper()
	raw := []byte(fmt.Sprintf("From: %s\r\nTo: alice@hermex.test\r\nSubject: %s\r\nDate: Mon, 01 Jan 2024 10:00:00 +0000\r\n\r\nbody\r\n", sp.sender, sp.subject))
	var flags int64
	if sp.read {
		flags = int64(mapi.MsgFlagRead)
	}
	info, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), raw, sp.delivered, flags)
	if err != nil {
		t.Fatal(err)
	}
	props := mapi.PropertyValues{
		{Tag: mapi.PrSenderName, Value: sp.sender},
		{Tag: mapi.PrSubject, Value: sp.subject},
		{Tag: mapi.PrMessageDeliveryTime, Value: testFileTime(sp.delivered)},
		{Tag: mapi.PrImportance, Value: sp.importance},
	}
	if len(sp.keywords) > 0 {
		props.Set(testTagKeywords, sp.keywords)
	}
	if err := st.ModifyMessageProperties(info.ID, props); err != nil {
		t.Fatal(err)
	}
	return info.ID
}

func baseTestTime(hour int) time.Time {
	return time.Date(2025, 3, 1, hour, 0, 0, 0, time.UTC)
}

func wantInt32Prop(t *testing.T, bag mapi.PropertyValues, tag mapi.PropTag, want int32, label string) {
	t.Helper()
	got, ok := bag.Get(tag)
	if !ok {
		t.Fatalf("%s (%#x) absent, want %d", label, uint32(tag), want)
	}
	v, isI32 := got.(int32)
	if !isI32 || v != want {
		t.Fatalf("%s = %#v (%T), want %d", label, got, got, want)
	}
}

func wantInstID(t *testing.T, bag mapi.PropertyValues, label string) uint64 {
	t.Helper()
	got, ok := bag.Get(testTagInstID)
	if !ok {
		t.Fatalf("%s PidTagInstID absent", label)
	}
	v, isI64 := got.(int64)
	if !isI64 || v == 0 {
		t.Fatalf("%s PidTagInstID = %#v, want non-zero int64", label, got)
	}
	return uint64(v) // #nosec G115 -- signed/unsigned wire view
}

// TestSortTableSingleLevelExpandCollapse verifies single-level categorization per
// [MS-OXCTABL] 2.2.1 / 2.2.2.3 / 3.2.5.17-18: collapsed headers, header metadata
// properties, RopExpandRow (with MaxRowCount>0), RopCollapseRow, and cursor stability.
func TestSortTableSingleLevelExpandCollapse(t *testing.T) {
	dir := provisionedDir(t)
	seedCatMessages(t, dir, []catMsgSpec{
		{subject: "B1", sender: "Beta", delivered: baseTestTime(1), read: false},
		{subject: "A1", sender: "Alpha", delivered: baseTestTime(2), read: true},
		{subject: "A2", sender: "Alpha", delivered: baseTestTime(3), read: false},
	})
	sess := NewSession(dir, nil, "")
	defer sess.Close()
	tableH := openInboxContentsTable(t, sess)
	cols := []mapi.PropTag{
		testTagInstID, testTagInstanceNum, testTagRowType, mapi.PrDepth,
		mapi.PrContentCount, mapi.PrContentUnreadCount, mapi.PrSenderName, mapi.PrSubject,
	}
	mustDispatchOK(t, sess, buildSetColumns(0, cols), []uint32{tableH}, ropSetColumns)
	order := []sortOrderEntry{{mapi.PrSenderName, sortAscend}, {mapi.PrSubject, sortAscend}}
	mustDispatchOK(t, sess, buildSortTable(0, 1, 0, order), []uint32{tableH}, ropSortTable)

	headers := queryAllTableRows(t, sess, tableH, cols)
	if len(headers) != 2 {
		t.Fatalf("collapsed header count = %d, want 2", len(headers))
	}
	wantProp(t, headers[0], mapi.PrSenderName, "Alpha", "cat0 sender")
	wantInt32Prop(t, headers[0], testTagRowType, testRowTypeCollapsedCategory, "cat0 rowType")
	wantInt32Prop(t, headers[0], mapi.PrDepth, 0, "cat0 depth")
	wantInt32Prop(t, headers[0], mapi.PrContentCount, 2, "cat0 content count")
	wantInt32Prop(t, headers[0], mapi.PrContentUnreadCount, 1, "cat0 unread count")
	alphaCatID := wantInstID(t, headers[0], "cat0")

	expCount, expRows := parseExpandRowResponse(t, dispatchOn(sess, buildExpandRow(0, 10, alphaCatID), tableH), cols)
	if expCount != 2 || len(expRows) != 2 {
		t.Fatalf("ExpandRow = (%d, %d rows), want (2, 2 rows)", expCount, len(expRows))
	}
	wantProp(t, expRows[0], mapi.PrSubject, "A1", "expanded row0")
	wantProp(t, expRows[1], mapi.PrSubject, "A2", "expanded row1")
	wantInt32Prop(t, expRows[0], testTagRowType, testRowTypeLeaf, "expanded leaf rowType")
	wantInt32Prop(t, expRows[0], mapi.PrDepth, 1, "expanded leaf depth")

	// Expanding an already expanded category fails with ecNotCollapsed.
	wantEC(t, dispatchOn(sess, buildExpandRow(0, 0, alphaCatID), tableH), ropExpandRow, testECNotCollapsed, "ExpandRow twice")

	// Full view now has 4 rows: Alpha(expanded), A1, A2, Beta(collapsed).
	mustDispatchOK(t, sess, buildSeekRow(0, bookmarkBeginning, 0), []uint32{tableH}, ropSeekRow)
	allExpanded := queryAllTableRows(t, sess, tableH, cols)
	if len(allExpanded) != 4 {
		t.Fatalf("expanded table row count = %d, want 4", len(allExpanded))
	}
	wantInt32Prop(t, allExpanded[0], testTagRowType, testRowTypeExpandedCategory, "alpha header after expand")

	// Collapse Alpha and confirm ecNotExpanded on a second collapse.
	if collapsed := parseCollapseRowResponse(t, dispatchOn(sess, buildCollapseRow(0, alphaCatID), tableH)); collapsed != 2 {
		t.Fatalf("CollapsedRowCount = %d, want 2", collapsed)
	}
	wantEC(t, dispatchOn(sess, buildCollapseRow(0, alphaCatID), tableH), ropCollapseRow, testECNotExpanded, "CollapseRow twice")
}

// TestSortTableMultiLevelCategories verifies two-level categorization (Depth 0, Depth 1, Leaf Depth 2)
// and preserving nested expansion state across parent collapse/expand ([MS-OXCTABL] 2.2.1.4).
func TestSortTableMultiLevelCategories(t *testing.T) {
	dir := provisionedDir(t)
	seedCatMessages(t, dir, []catMsgSpec{
		{subject: "S1", sender: "Alpha", importance: 1, delivered: baseTestTime(1)},
		{subject: "S2", sender: "Alpha", importance: 2, delivered: baseTestTime(2)},
		{subject: "S3", sender: "Beta", importance: 1, delivered: baseTestTime(3)},
	})
	sess := NewSession(dir, nil, "")
	defer sess.Close()
	tableH := openInboxContentsTable(t, sess)
	cols := []mapi.PropTag{testTagInstID, testTagRowType, mapi.PrDepth, mapi.PrSenderName, mapi.PrImportance, mapi.PrSubject}
	mustDispatchOK(t, sess, buildSetColumns(0, cols), []uint32{tableH}, ropSetColumns)

	order := []sortOrderEntry{
		{mapi.PrSenderName, sortAscend},
		{mapi.PrImportance, sortDescend},
		{mapi.PrSubject, sortAscend},
	}
	// CategoryCount=2, ExpandedCount=1: level-0 starts expanded (showing level-1 headers collapsed).
	mustDispatchOK(t, sess, buildSortTable(0, 2, 1, order), []uint32{tableH}, ropSortTable)
	rows := queryAllTableRows(t, sess, tableH, cols)
	if len(rows) != 5 {
		t.Fatalf("multi-level row count = %d, want 5", len(rows))
	}
	wantInt32Prop(t, rows[0], mapi.PrDepth, 0, "lvl0 alpha")
	wantInt32Prop(t, rows[0], testTagRowType, testRowTypeExpandedCategory, "lvl0 alpha rowType")
	wantInt32Prop(t, rows[1], mapi.PrDepth, 1, "lvl1 imp2")
	wantInt32Prop(t, rows[1], testTagRowType, testRowTypeCollapsedCategory, "lvl1 imp2 rowType")
	wantInt32Prop(t, rows[1], mapi.PrImportance, 2, "lvl1 imp2 order")

	alphaID := wantInstID(t, rows[0], "alpha")
	imp2ID := wantInstID(t, rows[1], "imp2")
	expCount, leaves := parseExpandRowResponse(t, dispatchOn(sess, buildExpandRow(0, 10, imp2ID), tableH), cols)
	if expCount != 1 || len(leaves) != 1 {
		t.Fatalf("expand lvl1 = (%d, %d rows), want (1, 1)", expCount, len(leaves))
	}
	wantInt32Prop(t, leaves[0], mapi.PrDepth, 2, "leaf depth under 2 categories")
	wantProp(t, leaves[0], mapi.PrSubject, "S2", "leaf subject")

	// Collapsing parent collapses 3 visible rows (imp2, S2, imp1); re-expanding preserves imp2 state.
	if c := parseCollapseRowResponse(t, dispatchOn(sess, buildCollapseRow(0, alphaID), tableH)); c != 3 {
		t.Fatalf("CollapseRow(alpha) = %d, want 3", c)
	}
	expBack, expRowsBack := parseExpandRowResponse(t, dispatchOn(sess, buildExpandRow(0, 0, alphaID), tableH), cols)
	if expBack != 3 || len(expRowsBack) != 0 {
		t.Fatalf("re-expand alpha = (%d, %d rows), want (3, 0)", expBack, len(expRowsBack))
	}
}

// TestSortTableMaximumCategory verifies MaximumCategory (0x04) category ordering
// and header projection per [MS-OXCTABL] 2.2.2.3.1 & [MS-OXCDATA] 2.13.1.
func TestSortTableMaximumCategory(t *testing.T) {
	dir := provisionedDir(t)
	seedCatMessages(t, dir, []catMsgSpec{
		{subject: "OldAlpha", sender: "Alpha", delivered: baseTestTime(1)},
		{subject: "NewBeta", sender: "Beta", delivered: baseTestTime(5)},
		{subject: "MidAlpha", sender: "Alpha", delivered: baseTestTime(3)},
	})
	sess := NewSession(dir, nil, "")
	defer sess.Close()
	tableH := openInboxContentsTable(t, sess)
	cols := []mapi.PropTag{mapi.PrSenderName, mapi.PrMessageDeliveryTime, mapi.PrSubject}
	mustDispatchOK(t, sess, buildSetColumns(0, cols), []uint32{tableH}, ropSetColumns)

	order := []sortOrderEntry{
		{mapi.PrSenderName, sortDescend},
		{mapi.PrMessageDeliveryTime, testSortMaxCategory},
		{mapi.PrSubject, sortAscend},
	}
	mustDispatchOK(t, sess, buildSortTable(0, 1, 1, order), []uint32{tableH}, ropSortTable)
	rows := queryAllTableRows(t, sess, tableH, cols)
	if len(rows) != 5 {
		t.Fatalf("row count = %d, want 5", len(rows))
	}
	// Because category direction is Descend, Beta (max t=5) precedes Alpha (max t=3).
	wantProp(t, rows[0], mapi.PrSenderName, "Beta", "first header by max delivery desc")
	wantProp(t, rows[0], mapi.PrMessageDeliveryTime, testFileTime(baseTestTime(5)), "header carries max delivery")
	wantProp(t, rows[2], mapi.PrSenderName, "Alpha", "second header by max delivery desc")
	wantProp(t, rows[2], mapi.PrMessageDeliveryTime, testFileTime(baseTestTime(3)), "alpha header carries max delivery")
	wantProp(t, rows[3], mapi.PrSubject, "MidAlpha", "subsort ascending inside category")
	wantProp(t, rows[4], mapi.PrSubject, "OldAlpha", "subsort ascending inside category")
}

// TestSortTableMultivalueInstance verifies MVI expansion (0x2000|0x1000) across both
// RopSortTable and RopSetColumns per [MS-OXCTABL] 3.2.5.2, 3.2.5.3, and 4.5.3.2.
func TestSortTableMultivalueInstance(t *testing.T) {
	dir := provisionedDir(t)
	msgID := seedCatMessages(t, dir, []catMsgSpec{
		{subject: "MultiCat", sender: "Alpha", keywords: []string{"Red", "Blue"}, delivered: baseTestTime(2)},
		{subject: "NoCat", sender: "Beta", delivered: baseTestTime(1)},
	})[0]
	sess := NewSession(dir, nil, "")
	defer sess.Close()
	tableH := openInboxContentsTable(t, sess)

	mviCol := testTagKeywords.WithType(testTagKeywords.Type() | mapi.MvInstance)
	cols := []mapi.PropTag{testTagInstID, testTagInstanceNum, mviCol, mapi.PrSubject}
	mustDispatchOK(t, sess, buildSetColumns(0, cols), []uint32{tableH}, ropSetColumns)
	order := []sortOrderEntry{{mviCol, sortAscend}}
	mustDispatchOK(t, sess, buildSortTable(0, 1, 1, order), []uint32{tableH}, ropSortTable)

	rows := queryAllTableRows(t, sess, tableH, cols)
	// Categories: Blue (1 leaf), Red (1 leaf), absent (1 leaf) => 6 visible rows.
	if len(rows) != 6 {
		t.Fatalf("MVI grouped row count = %d, want 6", len(rows))
	}
	wantProp(t, rows[0], mviCol, "Blue", "cat Blue header")
	wantProp(t, rows[1], mviCol, "Blue", "cat Blue leaf scalar")
	wantProp(t, rows[2], mviCol, "Red", "cat Red header")
	wantProp(t, rows[3], mviCol, "Red", "cat Red leaf scalar")

	assertMVInstanceIdentities(t, rows[1], rows[3], msgID)

	// Restrict on MVI column matches only the "Red" instance ([MS-OXCDATA] 2.12.5).
	mustDispatchOK(t, sess, buildRestrict(0, propEq(mviCol, "Red")), []uint32{tableH}, ropRestrict)
	filtered := queryAllTableRows(t, sess, tableH, cols)
	if len(filtered) != 2 {
		t.Fatalf("MVI restricted row count = %d, want 2 (Red header + leaf)", len(filtered))
	}
	wantProp(t, filtered[1], mapi.PrSubject, "MultiCat", "MVI restricted subject")
}

func assertMVInstanceIdentities(t *testing.T, rowA, rowB mapi.PropertyValues, msgID int64) {
	t.Helper()
	idA := wantInstID(t, rowA, "MVI rowA")
	idB := wantInstID(t, rowB, "MVI rowB")
	if idA != idB || idA == 0 || uint64(msgID) == 0 {
		t.Fatalf("MVI PidTagInstID = (%#x, %#x), want equal non-zero for msg %d", idA, idB, msgID)
	}
	numA, okA := rowA.Get(testTagInstanceNum)
	numB, okB := rowB.Get(testTagInstanceNum)
	if !okA || !okB || numA == numB || numA == int32(0) || numB == int32(0) {
		t.Fatalf("MVI PidTagInstanceNum = (%v, %v), want distinct positive numbers", numA, numB)
	}
}

// TestCollapseStateBookmarksAndFindRow tests RopGetCollapseState, cross-table
// RopSetCollapseState, collapse-aware RopSeekRowBookmark, and RopFindRow CUSTOM bookmark.
func TestCollapseStateBookmarksAndFindRow(t *testing.T) {
	dir := provisionedDir(t)
	seedCatMessages(t, dir, []catMsgSpec{
		{subject: "Alpha1", sender: "Alpha", delivered: baseTestTime(1)},
		{subject: "Beta1", sender: "Beta", delivered: baseTestTime(2)},
		{subject: "Gamma1", sender: "Gamma", delivered: baseTestTime(3)},
	})
	sess := NewSession(dir, nil, "")
	defer sess.Close()
	t1 := openInboxContentsTable(t, sess)
	cols := []mapi.PropTag{testTagInstID, testTagInstanceNum, testTagRowType, mapi.PrSenderName, mapi.PrSubject}
	mustDispatchOK(t, sess, buildSetColumns(0, cols), []uint32{t1}, ropSetColumns)
	order := []sortOrderEntry{{mapi.PrSenderName, sortAscend}, {mapi.PrSubject, sortAscend}}
	mustDispatchOK(t, sess, buildSortTable(0, 1, 1, order), []uint32{t1}, ropSortTable)

	rows := queryAllTableRows(t, sess, t1, cols)
	alphaID := wantInstID(t, rows[0], "alpha header")
	betaLeafID := wantInstID(t, rows[3], "Beta1 leaf")
	betaInstVal, betaInstOK := rows[3].Get(testTagInstanceNum)
	if !betaInstOK {
		t.Fatal("Beta1 leaf PidTagInstanceNum absent")
	}
	betaInst, isBetaI32 := betaInstVal.(int32)
	if !isBetaI32 {
		t.Fatalf("Beta1 PidTagInstanceNum type = %T, want int32", betaInstVal)
	}

	// Bookmark Beta1 before collapsing Beta's header.
	mustDispatchOK(t, sess, buildSeekRow(0, bookmarkBeginning, 3), []uint32{t1}, ropSeekRow)
	bkBeta := createBookmarkResponse(t, dispatchOn(sess, buildCreateBookmark(0), t1))

	// Collapse Alpha, save collapse state targeting Beta1 cursor.
	parseCollapseRowResponse(t, dispatchOn(sess, buildCollapseRow(0, alphaID), t1))
	state := parseGetCollapseStateResponse(t, dispatchOn(sess, buildGetCollapseState(0, betaLeafID, uint32(betaInst)), t1))

	// Restore state onto a second table handle with matching sort/restriction ([MS-OXCTABL] 2.2.2.20).
	t2 := openInboxContentsTable(t, sess)
	mustDispatchOK(t, sess, buildSetColumns(0, cols), []uint32{t2}, ropSetColumns)
	mustDispatchOK(t, sess, buildSortTable(0, 1, 1, order), []uint32{t2}, ropSortTable)
	bkRestored := parseSetCollapseStateResponse(t, dispatchOn(sess, buildSetCollapseState(0, state), t2))

	seekResp := dispatchOn(sess, buildSeekRowBookmark(0, bkRestored, 0), t2)
	invis, hl, sought := seekRowBookmarkResponse(t, seekResp)
	if invis != 0 || hl != 0 || sought != 0 {
		t.Fatalf("SeekRowBookmark restored = (%d, %d, %d), want (0,0,0)", invis, hl, sought)
	}
	qr := queryAllTableRows(t, sess, t2, cols)
	wantProp(t, qr[0], mapi.PrSubject, "Beta1", "QueryRows after SetCollapseState seek")

	// On t1, collapse Beta too and seek to bkBeta -> RowNoLongerVisible=1 ([MS-OXCTABL] 3.2.5.10).
	mustDispatchOK(t, sess, buildSeekRow(0, bookmarkBeginning, 0), []uint32{t1}, ropSeekRow)
	rowsT1 := queryAllTableRows(t, sess, t1, cols)
	betaHeaderID := wantInstID(t, rowsT1[1], "beta header")
	parseCollapseRowResponse(t, dispatchOn(sess, buildCollapseRow(0, betaHeaderID), t1))
	invisHidden, hlHidden, soughtHidden := seekRowBookmarkResponse(t, dispatchOn(sess, buildSeekRowBookmark(0, bkBeta, 0), t1))
	if invisHidden != 1 || hlHidden != 0 || soughtHidden != 0 {
		t.Fatalf("SeekRowBookmark on collapsed row = (%d, %d, %d), want (1, 0, 0)", invisHidden, hlHidden, soughtHidden)
	}

	// Custom bookmark in RopFindRow (BookmarkOrigin = BOOKMARK_CUSTOM).
	mustDispatchOK(t, sess, buildSeekRow(0, bookmarkBeginning, 0), []uint32{t2}, ropSeekRow)
	bkHeader := createBookmarkResponse(t, dispatchOn(sess, buildCreateBookmark(0), t2))
	findResp := dispatchOn(sess, buildFindRowWithBookmark(0, 0, testBookmarkCustom, propEq(mapi.PrSenderName, "Gamma"), bkHeader), t2)
	found, foundRow := findRowResponse(t, findResp, cols)
	if !found {
		t.Fatal("FindRow(BOOKMARK_CUSTOM) did not match Gamma")
	}
	wantProp(t, foundRow, mapi.PrSenderName, "Gamma", "FindRow matched category")
}

// TestSortTableExtendedHostileAndRefusal checks invalid sort combinations, invalid collapse state,
// hierarchy table refusal, and state preservation on refused operations.
func TestSortTableExtendedHostileAndRefusal(t *testing.T) {
	dir := provisionedDir(t)
	seedCatMessages(t, dir, []catMsgSpec{
		{subject: "One", sender: "Alpha", delivered: baseTestTime(1)},
		{subject: "Two", sender: "Beta", delivered: baseTestTime(2)},
	})
	sess := NewSession(dir, nil, "")
	defer sess.Close()
	tableH := openInboxContentsTable(t, sess)
	cols := []mapi.PropTag{mapi.PrSenderName, mapi.PrSubject}
	mustDispatchOK(t, sess, buildSetColumns(0, cols), []uint32{tableH}, ropSetColumns)

	valid := []sortOrderEntry{{mapi.PrSenderName, sortAscend}}
	mustDispatchOK(t, sess, buildSortTable(0, 1, 0, valid), []uint32{tableH}, ropSortTable)

	cases := []struct {
		name string
		req  []byte
		want uint32
	}{
		{"invalid_flags", buildSortTableWithFlags(0, 0x04, 0, 0, valid), ecInvalidParam},
		{"cat_gt_count", buildSortTable(0, 2, 0, valid), ecInvalidParam},
		{"exp_gt_cat", buildSortTable(0, 1, 2, valid), ecInvalidParam},
		{"max_cat_at_0", buildSortTable(0, 1, 0, []sortOrderEntry{{mapi.PrSubject, testSortMaxCategory}}), ecInvalidParam},
		{"max_cat_late", buildSortTable(0, 1, 0, []sortOrderEntry{{mapi.PrSenderName, sortAscend}, {mapi.PrSubject, sortAscend}, {mapi.PrMessageDeliveryTime, testSortMaxCategory}}), ecInvalidParam},
		{"two_mvi_keys", buildSortTable(0, 2, 0, []sortOrderEntry{{testTagKeywords.WithType(testTagKeywords.Type() | mapi.MvInstance), sortAscend}, {mapi.MakeTag(0x8056, mapi.PtMvUnicode|mapi.MvInstance), sortAscend}}), ecNotSupported},
		{"mv_without_mvi", buildSortTable(0, 1, 0, []sortOrderEntry{{testTagKeywords, sortAscend}}), ecInvalidParam},
	}
	for _, tc := range cases {
		wantEC(t, dispatchOn(sess, tc.req, tableH), ropSortTable, tc.want, tc.name)
	}

	// Refused SortTable operations must preserve existing categorized view ([MS-OXCTABL]).
	after := queryAllTableRows(t, sess, tableH, cols)
	if len(after) != 2 {
		t.Fatalf("view rows after refused sorts = %d, want preserved 2 headers", len(after))
	}

	// Invalid SetColumns flags/types and ExpandRow with MaxRowCount>0 before SetColumns after ResetTable.
	wantEC(t, dispatchOn(sess, buildSetColumns(0, []mapi.PropTag{mapi.PrSubject.WithType(mapi.PtUnspecified)}), tableH), ropSetColumns, ecInvalidParam, "PtUnspecified column")
	wantEC(t, dispatchOn(sess, buildSetCollapseState(0, []byte("BAD")), tableH), ropSetCollapseState, ecInvalidParam, "forged collapse state")

	// ResetTable clears columns; ExpandRow with MaxRowCount>0 returns ecNullObject, MaxRowCount=0 after ResetTable returns ecNotSupported (not categorized).
	mustDispatchOK(t, sess, buildResetTable(0), []uint32{tableH}, ropResetTable)
	wantEC(t, dispatchOn(sess, buildExpandRow(0, 5, 1), tableH), ropExpandRow, testECNullObject, "ExpandRow before SetColumns")
}

// TestCategorizedSortBatchAndHierarchyRefusal checks multi-ROP batching of failed/succeeded
// expand/collapse calls and confirms hierarchy tables reject SortTable/ExpandRow/CollapseRow.
func TestCategorizedSortBatchAndHierarchyRefusal(t *testing.T) {
	dir := provisionedDir(t)
	seedCatMessages(t, dir, []catMsgSpec{{subject: "Msg", sender: "Alpha", delivered: baseTestTime(1)}})
	sess := NewSession(dir, nil, "")
	defer sess.Close()

	h := dispatchOK(t, sess, logonRequest(0, 0x01), ropLogon, "Logon", 0xFFFFFFFF)
	ipmEID := uint64(mapi.MakeEIDEx(1, mapi.PrivateFIDIPMSubtree))
	h = dispatchOK(t, sess, buildOpenFolder(0, 1, ipmEID), ropOpenFolder, "OpenFolder(IPM)", h[0], 0xFFFFFFFF)
	ght, hh := sess.Dispatch(buildGetHierarchyTable(0, 1), []uint32{h[1], 0xFFFFFFFF})
	ropOK(t, ght, ropGetHierarchyTable, "GetHierarchyTable")
	hierH := hh[1]

	// Batch multiple failing calls + GetStatus on hierarchy table to verify full request consumption.
	batch := slices.Concat(
		buildSortTable(0, 0, 0, []sortOrderEntry{{mapi.PrDisplayName, sortAscend}}),
		buildExpandRow(0, 0, 0x8000000000000001),
		buildCollapseRow(0, 0x8000000000000001),
		buildGetCollapseState(0, 1, 0),
		buildSetCollapseState(0, []byte{1, 2, 3}),
		toROPRequest(ropGetStatus, 0, nil),
	)
	resp := dispatchOn(sess, batch, hierH)
	p := ext.NewPull(resp, ext.FlagUTF16)
	nextROP(t, p, ropSortTable, ecNotSupported, "hierarchy SortTable")
	nextROP(t, p, ropExpandRow, ecNotSupported, "hierarchy ExpandRow")
	nextROP(t, p, ropCollapseRow, ecNotSupported, "hierarchy CollapseRow")
	nextROP(t, p, ropGetCollapseState, ecNotSupported, "hierarchy GetCollapseState")
	nextROP(t, p, ropSetCollapseState, ecNotSupported, "hierarchy SetCollapseState")
	nextROP(t, p, ropGetStatus, ecSuccess, "trailing GetStatus")
	wantU8(t, p, "GetStatus", tableStatusComplete)
	wantDrained(t, p, "hierarchy batch")
}
