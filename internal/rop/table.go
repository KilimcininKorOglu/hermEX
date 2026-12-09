package rop

import (
	"bytes"
	"cmp"
	"errors"
	"regexp"
	"slices"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/ext"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

// PROPERTY_ROW row flags ([MS-OXCDATA] 2.8.1): NONE when every requested column
// is present on the row, FLAGGED otherwise.
const (
	propertyRowNone    uint8 = 0x00
	propertyRowFlagged uint8 = 0x01
)

// QueryRows seek positions ([MS-OXCTABL]: BOOKMARK_BEGINNING/CURRENT/END are the
// OLE stream-seek values 0/1/2) and the no-advance request flag.
const (
	bookmarkBeginning uint8 = 0
	bookmarkCurrent   uint8 = 1
	bookmarkEnd       uint8 = 2

	queryRowsNoAdvance uint8 = 0x01
)

// buildPropertyRow serializes one PROPERTY_ROW against the column set
// ([MS-OXCDATA] 2.8.1, mirroring cu_propvals_to_row + p_proprow): a NONE row
// (flag 0x00, then a bare value per column) when every column is present, else
// a FLAGGED row (flag 0x01, then a FLAGGED_PROPVAL per column, available with
// its value, or unavailable). The column proptag types how each value encodes.
func buildPropertyRow(out *ext.Push, columns []mapi.PropTag, props mapi.PropertyValues) error {
	return buildRow(out, columns, props, mapi.FlaggedPropVal{Flag: mapi.FlaggedUnavailable})
}

// buildGetPropsRow serializes the PROPERTY_ROW of RopGetPropertiesSpecific, where
// a property the object lacks is answered with the NotFound error in place of a
// value ([MS-OXCPRPT] 3.2.5.5 and the example in section 4.3), not the table's
// "unavailable" flag.
func buildGetPropsRow(out *ext.Push, columns []mapi.PropTag, props mapi.PropertyValues) error {
	return buildRow(out, columns, props, mapi.FlaggedPropVal{Flag: mapi.FlaggedError, Type: mapi.PtError, Value: uint32(ecNotFound)})
}

// buildRow serializes one PROPERTY_ROW, writing missing for a column the bag
// lacks.
func buildRow(out *ext.Push, columns []mapi.PropTag, props mapi.PropertyValues, missing mapi.FlaggedPropVal) error {
	allPresent := true
	for _, col := range columns {
		if _, ok := props.Get(col); !ok {
			allPresent = false
			break
		}
	}
	if allPresent {
		out.Uint8(propertyRowNone)
		for _, col := range columns {
			v, _ := props.Get(col)
			if err := out.PropValue(col.Type(), v); err != nil {
				return err
			}
		}
		return nil
	}
	out.Uint8(propertyRowFlagged)
	for _, col := range columns {
		if v, ok := props.Get(col); ok {
			if err := out.FlaggedPropVal(col, mapi.FlaggedPropVal{Flag: mapi.FlaggedAvailable, Value: v}); err != nil {
				return err
			}
		} else if err := out.FlaggedPropVal(col, missing); err != nil {
			return err
		}
	}
	return nil
}

// openTable resolves a handle to a table object. ok is false when the handle
// names something else, in which case the caller's error response is written
// here rather than at each call site.
func (s *Session) openTable(out *ext.Push, ropID uint8, handles []uint32, hindex uint8, ec uint32) (*object, bool) {
	table := s.get(handleAt(handles, hindex))
	if table == nil || table.kind != kindTable {
		writeErr(out, ropID, hindex, ec)
		return nil, false
	}
	return table, true
}

// openStoreTable is openTable for the ROPs that reach the store: those also need
// the table bound to one.
func (s *Session) openStoreTable(out *ext.Push, ropID uint8, handles []uint32, hindex uint8) (*object, bool) {
	table, ok := s.openTable(out, ropID, handles, hindex, ecError)
	if !ok {
		return nil, false
	}
	if table.store == nil {
		writeErr(out, ropID, hindex, ecError)
		return nil, false
	}
	return table, true
}

// openProjectedTable is openStoreTable for the ROPs that project row data: those
// also need the column set chosen, since a table with no columns can project
// nothing.
func (s *Session) openProjectedTable(out *ext.Push, ropID uint8, handles []uint32, hindex uint8) (*object, bool) {
	table, ok := s.openStoreTable(out, ropID, handles, hindex)
	if !ok {
		return nil, false
	}
	if table.table.columns == nil {
		writeErr(out, ropID, hindex, ecError)
		return nil, false
	}
	return table, true
}

// ropQueryRows handles RopQueryRows ([MS-OXCTABL] 2.2.2.5): it pages the table's
// row snapshot from the cursor, projects each row's columns from the store as a
// PROPERTY_ROW, advances the cursor (unless the no-advance flag is set), and
// frames SeekPosition + RowCount + the row bytes.
func (s *Session) ropQueryRows(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	flags, e1 := p.Uint8()
	forwardRead, e2 := p.Uint8()
	rowCount, e3 := p.Uint16()
	if e1 != nil || e2 != nil || e3 != nil {
		return false
	}
	table, ok := s.openProjectedTable(out, ropQueryRows, handles, hindex)
	if !ok {
		return true
	}
	ts := table.table
	total := ts.total()
	forward := forwardRead != 0

	idxs, newCursor := ts.pageIndices(int(rowCount), forward, total)
	rows, err := ts.encodeRows(table.store, idxs)
	if err != nil {
		writeErr(out, ropQueryRows, hindex, ecError)
		return true
	}
	if flags&queryRowsNoAdvance == 0 {
		ts.cursor = newCursor
	}
	seekPos := ts.seekPosition(forward, total)

	out.Uint8(ropQueryRows)
	out.Uint8(hindex)
	out.Uint32(ecSuccess)
	out.Uint8(seekPos)
	// #nosec G115 -- the length is bounded before it reaches the field, by the range check above it or by the 16-bit prefix the bytes were read with
	out.Uint16(uint16(len(idxs)))
	out.Raw(rows.Bytes())
	return true
}

// pullSeekRowRequest reads a RopSeekRow request. The offset is carried as an
// unsigned field but read as signed, and WantRowMovedCount is discarded because
// the response always reports the count.
func pullSeekRowRequest(p *ext.Pull) (seekPos uint8, offset uint32, ok bool) {
	seekPos, e1 := p.Uint8()
	offset, e2 := p.Uint32() // Offset, signed
	e3 := p.Skip(1)          // WantRowMovedCount
	return seekPos, offset, e1 == nil && e2 == nil && e3 == nil
}

// pageIndices selects the row indices one RopQueryRows emits, in emit order,
// and the cursor position the page leaves behind. A backward read walks down
// from the row before the cursor, so the two directions never return the same
// row twice.
func (ts *tableState) pageIndices(rowCount int, forward bool, total int) ([]int, int) {
	if !forward {
		start := max(ts.cursor-rowCount, 0)
		var idxs []int
		for i := ts.cursor - 1; i >= start; i-- {
			idxs = append(idxs, i)
		}
		return idxs, start
	}
	end := min(ts.cursor+rowCount, total)
	var idxs []int
	for i := ts.cursor; i < end; i++ {
		idxs = append(idxs, i)
	}
	return idxs, end
}

// encodeRows projects each index as a PROPERTY_ROW over the table's columns,
// into one buffer.
func (ts *tableState) encodeRows(store *objectstore.Store, idxs []int) (*ext.Push, error) {
	rows := ext.NewPush(ext.FlagUTF16)
	for _, i := range idxs {
		props, err := ts.rowProps(store, i)
		if err != nil {
			return nil, err
		}
		if err := buildPropertyRow(rows, ts.columns, props); err != nil {
			return nil, err
		}
	}
	return rows, nil
}

// seekPosition reports where the cursor now stands, which the response carries
// so the client knows whether it reached an end of the table.
func (ts *tableState) seekPosition(forward bool, total int) uint8 {
	switch {
	case forward && ts.cursor >= total:
		return bookmarkEnd
	case !forward && ts.cursor == 0:
		return bookmarkBeginning
	}
	return bookmarkCurrent
}

// ropGetHierarchyTable handles RopGetHierarchyTable ([MS-OXCFOLD] 2.2.1.13): it
// snapshots the folder's direct children into a new hierarchy table and returns
// the row count.
func (s *Session) ropGetHierarchyTable(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	ohindex, e1 := p.Uint8()    // OutputHandleIndex
	tableFlags, e2 := p.Uint8() // TableFlags
	if e1 != nil || e2 != nil {
		return false
	}
	folder, ok := s.openFolder(out, ropGetHierarchyTable, handles, hindex, ohindex)
	if !ok {
		return true
	}
	children, err := childFolders(folder.store, folder.folderID)
	if err != nil {
		writeErr(out, ropGetHierarchyTable, ohindex, ecError)
		return true
	}
	children, err = s.visibleChildFolders(folder.store, children)
	if err != nil {
		writeErr(out, ropGetHierarchyTable, ohindex, ecError)
		return true
	}
	h := s.alloc(&object{
		kind:  kindTable,
		store: folder.store,
		table: &tableState{
			kind:       tableHierarchy,
			folderID:   folder.folderID,
			notify:     tableFlags&tableFlagNoNotifications == 0,
			folders:    children,
			rights:     s.rightsFor(folder.store),
			memberOfDL: s.memberOfDLFunc(),
			logonID:    s.logonID,
		},
	})
	setHandle(handles, ohindex, h)

	out.Uint8(ropGetHierarchyTable)
	out.Uint8(ohindex)
	out.Uint32(ecSuccess)
	// #nosec G115 -- a Go slice length; the buffer it measures is orders of magnitude below the field
	out.Uint32(uint32(len(children))) // RowCount
	return true
}

// SortOrder Order values ([MS-OXCTABL] 2.2.1.3). v1 applies ascending/descending;
// the category orders (e.g. MAXIMUM_CATEGORY = 0x04) drive categorized tables,
// which RopSortTable rejects rather than silently flattening.
const (
	sortAscend  uint8 = 0x00
	sortDescend uint8 = 0x01
)

// sortKey is one resolved RopSortTable column: the property to order by and
// whether it sorts descending or serves as MaximumCategory aggregation.
type sortKey struct {
	tag         mapi.PropTag
	descending  bool
	maxCategory bool
}

// sortableType reports whether a property type has a defined sort order. Any other
// type (objects, restrictions, multivalue, ...) makes RopSortTable fail loud rather
// than return an unsorted table, the silent-error class this handler closes.
func sortableType(t mapi.PropType) bool {
	switch t {
	case mapi.PtShort, mapi.PtLong, mapi.PtCurrency, mapi.PtI8, mapi.PtSysTime,
		mapi.PtFloat, mapi.PtDouble, mapi.PtAppTime, mapi.PtBoolean,
		mapi.PtString8, mapi.PtUnicode, mapi.PtBinary:
		return true
	}
	return false
}

// compareValues orders two present property values. They are the Go types
// Push.PropValue emits for the column's type; a type mismatch (which the store
// should never produce) compares equal, so the stable sort keeps input order.
func compareValues(a, b any) int {
	if r, ok := compareNumbers(a, b); ok {
		return r
	}
	if r, ok := compareTextual(a, b); ok {
		return r
	}
	return 0
}

// compareNumbers orders the integer and floating-point types. ok is false when
// a is not one of them, or when b is a different type.
func compareNumbers(a, b any) (int, bool) {
	switch x := a.(type) {
	case int16:
		return compareOrdered(x, b)
	case int32:
		return compareOrdered(x, b)
	case int64:
		return compareOrdered(x, b)
	case uint64:
		return compareOrdered(x, b)
	case float32:
		return compareOrdered(x, b)
	case float64:
		return compareOrdered(x, b)
	}
	return 0, false
}

// compareTextual orders the remaining sortable types: booleans (false before
// true), strings and binary.
func compareTextual(a, b any) (int, bool) {
	switch x := a.(type) {
	case bool:
		if y, ok := b.(bool); ok {
			return compareBool(x, y), true
		}
	case string:
		if y, ok := b.(string); ok {
			return strings.Compare(x, y), true
		}
	case []byte:
		if y, ok := b.([]byte); ok {
			return bytes.Compare(x, y), true
		}
	}
	return 0, false
}

// compareOrdered compares x against b when b holds the same ordered type.
func compareOrdered[T cmp.Ordered](x T, b any) (int, bool) {
	y, ok := b.(T)
	if !ok {
		return 0, false
	}
	return cmp.Compare(x, y), true
}

// compareBool orders false before true.
func compareBool(x, y bool) int {
	switch {
	case x == y:
		return 0
	case !x:
		return -1
	}
	return 1
}

// viewTags is every property the active filter, sort, and categorization need,
// read independently of the display columns.
func (t *tableState) viewTags() []mapi.PropTag {
	tags := t.sortAndCategoryTags()
	if t.restriction != nil {
		tags = append(tags, restrictionTags(*t.restriction)...)
	}
	return withCharsetSiblings(tags)
}

// withCharsetSiblings adds, for every string tag, the same property under the
// other string type. The filter and sort read a value the store may hold under
// either tag, so fetching only the tag the client named would leave the sibling
// out of the bag and make a present property read as missing.
func withCharsetSiblings(tags []mapi.PropTag) []mapi.PropTag {
	for _, t := range tags {
		if sibling, isString := mapi.CharsetSiblingTag(t); isString {
			tags = append(tags, sibling)
			continue
		}
		switch t.Type() {
		case mapi.PtMvUnicode:
			tags = append(tags, t.WithType(mapi.PtMvString8))
		case mapi.PtMvString8:
			tags = append(tags, t.WithType(mapi.PtMvUnicode))
		}
	}
	return tags
}

// rowKeyProps fetches the given properties for one base row (an attachment bag is
// already in memory).
func (t *tableState) rowKeyProps(store *objectstore.Store, baseIdx int, tags []mapi.PropTag) (mapi.PropertyValues, error) {
	switch t.kind {
	case tableHierarchy:
		return folderProps(store, t.folders[baseIdx].ID, tags, t.rights)
	case tableAttachment:
		return t.attachments[baseIdx], nil
	default:
		return messageProps(store, t.messageIDs[baseIdx], tags)
	}
}

// rebuildView recomputes the QueryRows view from the immutable base, MVI
// expansion, filter, sort, and categorization, and resets the cursor to row 0.
func (t *tableState) rebuildView(store *objectstore.Store) error {
	t.cursor = 0
	if t.restriction == nil && len(t.sortKeys) == 0 && t.catCount == 0 && t.mviColTag == 0 {
		t.catRoots = nil
		t.catByID = nil
		t.rows = nil // identity (store order)
		t.syncViewIDs()
		return nil
	}
	n := t.baseCount()
	bags, err := t.keyProps(store, n)
	if err != nil {
		return err
	}
	leaves := t.filterLeaves(store, t.restriction, t.expandBaseLeaves(bags))
	t.buildCategorizedView(leaves)
	t.syncViewIDs()
	return nil
}

// syncViewIDs keeps row-diffing entity IDs aligned with the active view whenever a
// baseline is active, including identity returns after clearing filters or sorting.
func (t *tableState) syncViewIDs() {
	if t.rowCN != nil {
		t.viewIDs = t.visibleEntityIDs()
	}
}

// keyProps reads, for every base row, the properties the active filter and sort
// need. They are read once here rather than per comparison, because a sort
// touches a row many times.
func (t *tableState) keyProps(store *objectstore.Store, n int) ([]mapi.PropertyValues, error) {
	tags := t.viewTags()
	if t.kind == tableContents {
		return t.contentsKeyProps(store, n, tags)
	}
	bags := make([]mapi.PropertyValues, n)
	for i := range n {
		b, err := t.rowKeyProps(store, i, tags)
		if err != nil {
			return nil, err
		}
		bags[i] = b
	}
	return bags, nil
}

// contentsKeyProps reads the filter and sort properties for every row of a
// contents table in one batched read. A folder's rows all want the same few tags,
// and a contents table is the only kind large enough for a query per row to
// matter; the other kinds keep the per-row path. A row the batch has no entry for
// gets the zero bag, which is what an absent property set reads as.
func (t *tableState) contentsKeyProps(store *objectstore.Store, n int, tags []mapi.PropTag) ([]mapi.PropertyValues, error) {
	byID, err := store.MessagePropertiesBatch(t.messageIDs[:n], tags)
	if err != nil {
		return nil, err
	}
	computed, err := store.MessageComputedPropsBatch(t.messageIDs[:n], tags)
	if err != nil {
		return nil, err
	}
	bags := make([]mapi.PropertyValues, n)
	for i := range n {
		bag := byID[t.messageIDs[i]]
		for _, tv := range computed[t.messageIDs[i]] {
			bag.Set(tv.Tag, tv.Value)
		}
		bags[i] = bag
	}
	return bags, nil
}

// compareAbsent orders a pair where at least one side lacks the key. tie is true
// when both lack it, which leaves the decision to the next sort key.
func compareAbsent(aok, bok bool) (c int, tie bool) {
	if aok == bok {
		return 0, true // both absent: tie on this key
	}
	if !aok {
		return 1, false // a absent -> after b
	}
	return -1, false // b absent -> a before b
}

// ropSortTable handles RopSortTable ([MS-OXCTABL] 2.2.2.3 & 3.2.5.3): it orders
// and optionally categorizes a contents table, invalidates bookmarks, and resets cursor.
func (s *Session) ropSortTable(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	flags, count, catCount, expanded, ok := pullSortHeader(p)
	if !ok {
		return false
	}
	specs, framed := pullSortSpecs(p, int(count))
	if !framed {
		return false
	}
	table, bound := s.openStoreTable(out, ropSortTable, handles, hindex)
	if !bound {
		return true
	}
	ts := table.table
	if ts.kind != tableContents {
		writeErr(out, ropSortTable, hindex, ecNotSupported)
		return true
	}
	keys, code := validateSortSpecs(flags, catCount, expanded, specs)
	if code != ecSuccess {
		writeErr(out, ropSortTable, hindex, code)
		return true
	}
	if err := ts.applySortAndRebuild(table.store, keys, catCount, expanded); err != nil {
		writeErr(out, ropSortTable, hindex, ecError)
		return true
	}
	ts.bookmarks = nil
	out.Uint8(ropSortTable)
	out.Uint8(hindex)
	out.Uint32(ecSuccess)
	out.Uint8(tableStatusComplete)
	return true
}

func (t *tableState) applySortAndRebuild(store *objectstore.Store, keys []sortKey, catCount, expanded uint16) error {
	oldKeys, oldCat, oldExp := t.sortKeys, t.catCount, t.expandedCount
	t.sortKeys, t.catCount, t.expandedCount = keys, catCount, expanded
	if err := t.rebuildView(store); err != nil {
		t.sortKeys, t.catCount, t.expandedCount = oldKeys, oldCat, oldExp
		return err
	}
	return nil
}

// pullSortHeader reads the fixed part of a RopSortTable request.
func pullSortHeader(p *ext.Pull) (flags uint8, count, catCount, expanded uint16, ok bool) {
	flags, e1 := p.Uint8()     // SortTableFlags
	count, e2 := p.Uint16()    // SortOrderCount
	catCount, e3 := p.Uint16() // CategoryCount
	expanded, e4 := p.Uint16() // ExpandedCount
	return flags, count, catCount, expanded, e1 == nil && e2 == nil && e3 == nil && e4 == nil
}

// ropRestrict handles RopRestrict ([MS-OXCTABL] 2.2.2.4): it installs a filter so
// QueryRows returns only the matching rows. An empty restriction clears the filter.
// A restriction this server cannot evaluate fails loud (ecNotSupported) rather than
// returning an unfiltered table the client would trust, the silent-error class
// this handler closes.
func (s *Session) ropRestrict(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	e1 := p.Skip(1)           // RestrictFlags
	resSize, e2 := p.Uint16() // RestrictionDataSize
	if e1 != nil || e2 != nil {
		return false
	}
	raw, e3 := p.Raw(int(resSize)) // RestrictionData
	if e3 != nil {
		return false
	}
	table, ok := s.openStoreTable(out, ropRestrict, handles, hindex)
	if !ok {
		return true
	}
	var restriction *mapi.Restriction
	if resSize > 0 {
		r, err := ext.NewPull(raw, ext.FlagUTF16).Restriction()
		if err != nil {
			writeErr(out, ropRestrict, hindex, ecError)
			return true
		}
		if !restrictionSupported(r) {
			writeErr(out, ropRestrict, hindex, ecNotSupported)
			return true
		}
		restriction = &r
	}
	oldRes := table.table.restriction
	table.table.restriction = restriction
	if err := table.table.rebuildView(table.store); err != nil {
		table.table.restriction = oldRes
		writeErr(out, ropRestrict, hindex, ecError)
		return true
	}
	table.table.bookmarks = nil
	out.Uint8(ropRestrict)
	out.Uint8(hindex)
	out.Uint32(ecSuccess)
	out.Uint8(tableStatusComplete)
	return true
}

// Content-restriction fuzzy level ([MS-OXCDATA] 2.12.3.1).
const (
	fuzzyFullString      uint32 = 0x0000
	fuzzySubString       uint32 = 0x0001
	fuzzyPrefix          uint32 = 0x0002
	fuzzyPrefixOnAnyWord uint32 = 0x0010
	fuzzyPhraseMatch     uint32 = 0x0020
	fuzzyIgnoreCase      uint32 = 0x00010000
	fuzzyIgnoreNonSpace  uint32 = 0x00020000
	fuzzyLoose           uint32 = 0x00040000
)

// restrictionSupported reports whether the whole restriction tree is supported.
func restrictionSupported(r mapi.Restriction) bool {
	if compound, ok := compoundRestrictionOK(r); compound {
		return ok
	}
	return leafRestrictionSupported(r)
}

func compoundRestrictionOK(r mapi.Restriction) (matched, valid bool) {
	switch r.Type {
	case mapi.ResAnd, mapi.ResOr:
		kids, ok := r.Value.([]mapi.Restriction)
		return true, ok && allRestrictionsSupported(kids)
	case mapi.ResNot:
		inner, ok := r.Value.(mapi.Restriction)
		return true, ok && restrictionSupported(inner)
	default:
		return wrappedRestrictionOK(r)
	}
}

func wrappedRestrictionOK(r mapi.Restriction) (matched, valid bool) {
	switch r.Type {
	case mapi.ResComment, mapi.ResAnnotation:
		c, ok := r.Value.(mapi.CommentRestriction)
		return true, ok && (c.Res == nil || restrictionSupported(*c.Res))
	case mapi.ResCount:
		cr, ok := r.Value.(mapi.CountRestriction)
		return true, ok && restrictionSupported(cr.SubRes)
	case mapi.ResSub:
		sr, ok := r.Value.(mapi.SubRestriction)
		return true, ok && subRestrictionSupported(sr)
	}
	return false, false
}

var leafRestrictionChecks = map[mapi.RestrictionType]func(any) bool{
	mapi.ResExist: func(any) bool { return true },
	mapi.ResNull:  func(any) bool { return true },
	mapi.ResProperty: func(v any) bool {
		pr, ok := v.(mapi.PropertyRestriction)
		return ok && propertyRestrictionSupported(pr)
	},
	mapi.ResPropCompare: func(v any) bool {
		cp, ok := v.(mapi.ComparePropsRestriction)
		return ok && comparePropsSupported(cp)
	},
	mapi.ResContent: func(v any) bool {
		c, ok := v.(mapi.ContentRestriction)
		return ok && contentRestrictionSupported(c)
	},
	mapi.ResBitmask: func(v any) bool {
		b, ok := v.(mapi.BitmaskRestriction)
		return ok && bitmaskRestrictionSupported(b)
	},
	mapi.ResSize: func(v any) bool {
		sz, ok := v.(mapi.SizeRestriction)
		return ok && basicRelopSupported(sz.Relop)
	},
}

func leafRestrictionSupported(r mapi.Restriction) bool {
	check, ok := leafRestrictionChecks[r.Type]
	return ok && check(r.Value)
}

func allRestrictionsSupported(kids []mapi.Restriction) bool {
	for i := range kids {
		if !restrictionSupported(kids[i]) {
			return false
		}
	}
	return true
}

func subRestrictionSupported(sr mapi.SubRestriction) bool {
	tag := mapi.PropTag(sr.SubObject)
	if tag != mapi.PrMessageRecipients && tag != mapi.PrMessageAttachments {
		return false
	}
	return restrictionSupported(sr.Res)
}

func propertyRestrictionSupported(pr mapi.PropertyRestriction) bool {
	if pr.Relop == mapi.RelopRE {
		return regexPropertySupported(pr.PropTag, pr.PropVal.Value)
	}
	if pr.PropTag.Type().IsMultivalue() {
		return pr.Relop == mapi.RelopEQ || pr.Relop == mapi.RelopNE || pr.Relop == mapi.RelopMemberOfDL
	}
	return relopSupported(pr.Relop)
}

func regexPropertySupported(tag mapi.PropTag, val any) bool {
	t := tag.Type()
	if t != mapi.PtUnicode && t != mapi.PtString8 {
		return false
	}
	pat, ok := val.(string)
	if !ok || len(pat) > 1024 {
		return false
	}
	re, err := regexp.Compile(pat)
	return err == nil && re != nil
}

func comparePropsSupported(cp mapi.ComparePropsRestriction) bool {
	if cp.PropTag1.Type().IsMultivalue() || cp.PropTag2.Type().IsMultivalue() {
		return false
	}
	if cp.Relop == mapi.RelopRE {
		return isStringPropType(cp.PropTag1.Type()) && isStringPropType(cp.PropTag2.Type())
	}
	return relopSupported(cp.Relop)
}

func isStringPropType(t mapi.PropType) bool {
	return t == mapi.PtUnicode || t == mapi.PtString8
}

func basicRelopSupported(relop mapi.Relop) bool {
	switch relop {
	case mapi.RelopLT, mapi.RelopLE, mapi.RelopGT, mapi.RelopGE, mapi.RelopEQ, mapi.RelopNE:
		return true
	}
	return false
}

func relopSupported(relop mapi.Relop) bool {
	return basicRelopSupported(relop) || relop == mapi.RelopRE || relop == mapi.RelopMemberOfDL
}

func bitmaskRestrictionSupported(b mapi.BitmaskRestriction) bool {
	if b.Relop != mapi.BmrEqz && b.Relop != mapi.BmrNez {
		return false
	}
	switch b.PropTag.Type() {
	case mapi.PtLong, mapi.PtShort, mapi.PtI8:
		return true
	}
	return false
}

func contentRestrictionSupported(c mapi.ContentRestriction) bool {
	switch c.PropTag.Type() {
	case mapi.PtUnicode, mapi.PtString8, mapi.PtMvUnicode, mapi.PtMvString8, mapi.PtBinary, mapi.PtMvBinary:
	default:
		return false
	}
	allowedFlags := fuzzyIgnoreCase | fuzzyIgnoreNonSpace | fuzzyLoose
	if c.FuzzyLevel&^(uint32(0xFFFF)|allowedFlags) != 0 {
		return false
	}
	switch c.FuzzyLevel & 0xFFFF {
	case fuzzyFullString, fuzzySubString, fuzzyPrefix, fuzzyPrefixOnAnyWord, fuzzyPhraseMatch:
		return true
	}
	return false
}

// restrictionTags collects every property the restriction references, so
// rebuildView can project them per row independently of the display columns.
func restrictionTags(r mapi.Restriction) []mapi.PropTag {
	switch r.Type {
	case mapi.ResAnd, mapi.ResOr:
		return collectKidRestrictionTags(r.Value)
	case mapi.ResNot:
		if inner, ok := r.Value.(mapi.Restriction); ok {
			return restrictionTags(inner)
		}
	case mapi.ResComment, mapi.ResAnnotation:
		if c, ok := r.Value.(mapi.CommentRestriction); ok && c.Res != nil {
			return restrictionTags(*c.Res)
		}
	case mapi.ResCount:
		if cr, ok := r.Value.(mapi.CountRestriction); ok {
			return restrictionTags(cr.SubRes)
		}
	default:
		return leafRestrictionTags(r)
	}
	return nil
}

func collectKidRestrictionTags(v any) []mapi.PropTag {
	kids, ok := v.([]mapi.Restriction)
	if !ok {
		return nil
	}
	var tags []mapi.PropTag
	for i := range kids {
		tags = append(tags, restrictionTags(kids[i])...)
	}
	return tags
}

var leafRestrictionTagExtractors = map[mapi.RestrictionType]func(any) []mapi.PropTag{
	mapi.ResExist: func(v any) []mapi.PropTag {
		if e, ok := v.(mapi.ExistRestriction); ok {
			return []mapi.PropTag{e.PropTag}
		}
		return nil
	},
	mapi.ResProperty: func(v any) []mapi.PropTag {
		if pr, ok := v.(mapi.PropertyRestriction); ok {
			return []mapi.PropTag{pr.PropTag}
		}
		return nil
	},
	mapi.ResPropCompare: func(v any) []mapi.PropTag {
		if cp, ok := v.(mapi.ComparePropsRestriction); ok {
			return []mapi.PropTag{cp.PropTag1, cp.PropTag2}
		}
		return nil
	},
	mapi.ResContent: func(v any) []mapi.PropTag {
		if c, ok := v.(mapi.ContentRestriction); ok {
			return []mapi.PropTag{c.PropTag}
		}
		return nil
	},
	mapi.ResBitmask: func(v any) []mapi.PropTag {
		if b, ok := v.(mapi.BitmaskRestriction); ok {
			return []mapi.PropTag{b.PropTag}
		}
		return nil
	},
	mapi.ResSize: func(v any) []mapi.PropTag {
		if sz, ok := v.(mapi.SizeRestriction); ok {
			return []mapi.PropTag{sz.PropTag}
		}
		return nil
	},
}

func leafRestrictionTags(r mapi.Restriction) []mapi.PropTag {
	extract, ok := leafRestrictionTagExtractors[r.Type]
	if !ok {
		return nil
	}
	return extract(r.Value)
}

func evalRestriction(r mapi.Restriction, props mapi.PropertyValues) bool {
	return objectstore.EvalRestriction(r, props)
}

func (t *tableState) evalRowRestriction(store *objectstore.Store, baseIdx int, r mapi.Restriction, props mapi.PropertyValues, counts *objectstore.CountState) bool {
	if t.kind == tableContents && store != nil && baseIdx >= 0 && baseIdx < len(t.messageIDs) {
		ctx := store.MessageEvalContext(t.messageIDs[baseIdx], counts, t.memberOfDL)
		return objectstore.EvalRestrictionWith(r, props, ctx)
	}
	return objectstore.EvalRestrictionWith(r, props, &objectstore.RestrictionEvalContext{
		Counts:     counts,
		MemberOfDL: t.memberOfDL,
	})
}

func (s *Session) memberOfDLFunc() func(memberVal, dlVal any) bool {
	browser, ok := s.accounts.(directory.MListMemberBrowser)
	if !ok {
		return nil
	}
	return func(memberVal, dlVal any) bool {
		return s.matchMemberOfDL(browser, memberVal, dlVal)
	}
}

func (s *Session) matchMemberOfDL(browser directory.MListMemberBrowser, memberVal, dlVal any) bool {
	memberAddr := extractRestrictionSMTP(memberVal)
	dlAddr := extractRestrictionSMTP(dlVal)
	if memberAddr == "" || dlAddr == "" {
		return false
	}
	if !s.dlReachable(dlAddr) {
		return false
	}
	members, found, err := browser.BrowseMListMembers(dlAddr)
	if err != nil || !found {
		return false
	}
	for i := range members {
		if strings.EqualFold(members[i], memberAddr) {
			return true
		}
	}
	return false
}

func (s *Session) dlReachable(dlAddr string) bool {
	if s.owner == "" {
		return true
	}
	reach, err := directory.MayReach(s.accounts, s.owner, dlAddr)
	return err == nil && reach
}

func extractRestrictionSMTP(v any) string {
	switch x := v.(type) {
	case string:
		return normalizeRestrictionSMTP(x)
	case []byte:
		return extractEntryIDSMTP(x)
	}
	return ""
}

func normalizeRestrictionSMTP(s string) string {
	if smtp, ok := essdnToSMTP(s); ok {
		return strings.ToLower(strings.TrimSpace(smtp))
	}
	trimmed := strings.ToLower(strings.TrimSpace(strings.TrimRight(s, "\x00")))
	if strings.Contains(trimmed, "@") && !strings.ContainsAny(trimmed, " \t\r\n") {
		return trimmed
	}
	return ""
}

func extractEntryIDSMTP(raw []byte) string {
	parts := bytes.Split(raw, []byte{0})
	for i := range parts {
		if smtp := normalizeRestrictionSMTP(string(parts[i])); smtp != "" {
			return smtp
		}
	}
	return ""
}

// ropSeekRow handles RopSeekRow ([MS-OXCTABL] 2.2.2.6): it moves the cursor by a
// signed offset from an origin (beginning/current/end), clamped to the view, and
// reports whether it stopped short and how many rows it actually moved.
func (s *Session) ropSeekRow(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	seekPos, off, framed := pullSeekRowRequest(p)
	if !framed {
		return false
	}
	table, ok := s.openTable(out, ropSeekRow, handles, hindex, ecError)
	if !ok {
		return true
	}
	ts := table.table
	total := ts.total()
	origin, valid := ts.seekOrigin(seekPos)
	if !valid {
		writeErr(out, ropSeekRow, hindex, ecError)
		return true
	}
	// #nosec G115 -- the signed and unsigned views of the same 32 bits
	offset := int32(off)
	// Both target and origin are clamped into [0, total], a Go slice length, so
	// their difference fits an int32 with room to spare.
	target := min(max(origin+int(offset), 0), total)
	ts.cursor = target
	// #nosec G115 -- target and origin are both in [0, total], a Go slice length, so the difference is far inside int32
	sought := int32(target - origin)
	var hasSoughtLess uint8
	if sought != offset {
		hasSoughtLess = 1
	}
	out.Uint8(ropSeekRow)
	out.Uint8(hindex)
	out.Uint32(ecSuccess)
	out.Uint8(hasSoughtLess)
	// #nosec G115 -- the signed and unsigned views of the same 32 bits, which is what RowsSought carries on the wire
	out.Uint32(uint32(sought))
	return true
}

// FindRow direction flag ([MS-OXCTABL] 2.2.2.13): forward (0x00) scans from the
// origin toward the end, backward toward the beginning.
const findRowBackward uint8 = 0x01

// matchRow reports whether the visible row at viewIdx satisfies r, including
// category heading rows and MVI-expanded leaves.
func (t *tableState) matchRow(store *objectstore.Store, viewIdx int, r *mapi.Restriction) (bool, error) {
	if r == nil {
		return true, nil
	}
	if t.rows != nil && t.rows[viewIdx].cat != nil {
		return evalRestriction(*r, t.categoryRow(t.rows[viewIdx].cat)), nil
	}
	tags := stripMviTags(restrictionTags(*r))
	baseIdx := t.baseIndex(viewIdx)
	props, err := t.rowKeyProps(store, baseIdx, tags)
	if err != nil {
		return false, err
	}
	if t.rows != nil && t.rows[viewIdx].hasMVIVal {
		vr := t.rows[viewIdx]
		props = effectiveLeafBag(tableLeaf{hasMVIVal: true, mviTag: vr.mviTag, mviVal: vr.mviVal, bag: props})
	}
	return t.evalRowRestriction(store, baseIdx, *r, props, nil), nil
}

// ropFindRow handles RopFindRow ([MS-OXCTABL] 2.2.2.13): it scans the view from an
// origin (beginning/current/end/custom bookmark) for the first row matching a restriction.
func (s *Session) ropFindRow(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	req, ok := pullFindRowRequest(p)
	if !ok {
		return false
	}
	table, ok := s.openProjectedTable(out, ropFindRow, handles, hindex)
	if !ok {
		return true
	}
	ts := table.table
	restriction, ok := parseFindRowRestriction(out, hindex, req.restrictionData)
	if !ok {
		return true
	}
	start, rowInvisible, originEC := ts.resolveFindStart(req.seekPos, req.bookmark)
	if originEC != ecSuccess {
		writeErr(out, ropFindRow, hindex, originEC)
		return true
	}
	found, err := ts.scanForRow(table.store, start, restriction, req.flags&findRowBackward != 0)
	if err != nil {
		writeErr(out, ropFindRow, hindex, ecError)
		return true
	}
	return writeFindRowResponse(out, hindex, table.store, ts, found, rowInvisible)
}

func writeFindRowResponse(out *ext.Push, hindex uint8, store *objectstore.Store, ts *tableState, found int, rowInvisible uint8) bool {
	var rowBytes []byte
	if found >= 0 {
		ts.cursor = found
		var err error
		if rowBytes, err = ts.encodeRow(store, found); err != nil {
			writeErr(out, ropFindRow, hindex, ecError)
			return true
		}
	}
	out.Uint8(ropFindRow)
	out.Uint8(hindex)
	out.Uint32(ecSuccess)
	out.Uint8(rowInvisible)
	if rowBytes == nil {
		out.Uint8(0)
		return true
	}
	out.Uint8(1)
	out.Raw(rowBytes)
	return true
}

type findRowRequest struct {
	flags           uint8
	seekPos         uint8
	restrictionData []byte
	bookmark        []byte
}

func pullFindRowRequest(p *ext.Pull) (findRowRequest, bool) {
	var req findRowRequest
	flags, e1 := p.Uint8()
	resSize, e2 := p.Uint16()
	if e1 != nil || e2 != nil {
		return req, false
	}
	raw, e3 := p.Raw(int(resSize)) // RestrictionData
	if e3 != nil {
		return req, false
	}
	seekPos, e4 := p.Uint8()
	bk, e5 := p.BinShort()
	if e4 != nil || e5 != nil {
		return req, false
	}
	return findRowRequest{flags: flags, seekPos: seekPos, restrictionData: raw, bookmark: bk}, true
}

func (ts *tableState) resolveFindStart(seekPos uint8, bkBytes []byte) (int, uint8, uint32) {
	if start, ok := ts.seekOrigin(seekPos); ok {
		return start, 0, ecSuccess
	}
	if seekPos != bookmarkCustom {
		return 0, 0, ecNotSupported
	}
	if len(bkBytes) < 2 {
		return 0, 0, ecInvalidBookmark
	}
	ts.ensureBookmarks()
	idx := (uint16(bkBytes[0]) << 8) | uint16(bkBytes[1])
	bk, exists := ts.bookmarks[idx]
	if !exists {
		return 0, 0, ecInvalidBookmark
	}
	origin, invisible := ts.resolveBookmarkOrigin(bk)
	return origin, invisible, ecSuccess
}

// parseFindRowRestriction decodes the request's restriction, if it carries one.
// A nil restriction matches every row. ok=false means the response was already
// written.
func parseFindRowRestriction(out *ext.Push, hindex uint8, data []byte) (*mapi.Restriction, bool) {
	if len(data) == 0 {
		return nil, true
	}
	r, err := ext.NewPull(data, ext.FlagUTF16).Restriction()
	if err != nil {
		writeErr(out, ropFindRow, hindex, ecError)
		return nil, false
	}
	if !restrictionSupported(r) {
		writeErr(out, ropFindRow, hindex, ecNotSupported)
		return nil, false
	}
	return &r, true
}

// seekOrigin resolves a bookmark origin to the row index a scan starts from.
// ok=false for a custom or invalid bookmark, which this table does not serve.
func (ts *tableState) seekOrigin(seekPos uint8) (int, bool) {
	switch seekPos {
	case bookmarkBeginning:
		return 0, true
	case bookmarkCurrent:
		return ts.cursor, true
	case bookmarkEnd:
		return ts.total(), true
	}
	return 0, false
}

// scanForRow walks the table from start until a row matches the restriction,
// returning its index or -1 when none does. A store error stops the scan.
func (ts *tableState) scanForRow(store *objectstore.Store, start int, restriction *mapi.Restriction, backward bool) (int, error) {
	total := ts.total()
	step := 1
	if backward {
		// A backward scan starts at the row before the origin, so the origin's own
		// row is not re-examined.
		start, step = start-1, -1
	}
	for i := start; i >= 0 && i < total; i += step {
		match, err := ts.matchRow(store, i, restriction)
		if err != nil {
			return -1, err
		}
		if match {
			return i, nil
		}
	}
	return -1, nil
}

// encodeRow serializes one row as a PROPERTY_ROW over the table's columns.
func (ts *tableState) encodeRow(store *objectstore.Store, index int) ([]byte, error) {
	row, err := ts.rowProps(store, index)
	if err != nil {
		return nil, err
	}
	rp := ext.NewPush(ext.FlagUTF16)
	if err := buildPropertyRow(rp, ts.columns, row); err != nil {
		return nil, err
	}
	return rp.Bytes(), nil
}

// ropGetStatus handles RopGetStatus ([MS-OXCTABL] 2.2.2.9): it reports the table's
// asynchronous-operation status. hermEX builds every table synchronously, so the
// table is always fully populated: the status is TBLSTAT_COMPLETE.
func (s *Session) ropGetStatus(_ *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	_, ok := s.openTable(out, ropGetStatus, handles, hindex, ecNotSupported)
	if !ok {
		return true
	}
	out.Uint8(ropGetStatus)
	out.Uint8(hindex)
	out.Uint32(ecSuccess)
	out.Uint8(tableStatusComplete)
	return true
}

// ropQueryPosition handles RopQueryPosition ([MS-OXCTABL] 2.2.2.5): it returns the
// cursor's current row index (Numerator) and the table's row count (Denominator).
func (s *Session) ropQueryPosition(_ *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	table, ok := s.openTable(out, ropQueryPosition, handles, hindex, ecNotSupported)
	if !ok {
		return true
	}
	ts := table.table
	out.Uint8(ropQueryPosition)
	out.Uint8(hindex)
	out.Uint32(ecSuccess)
	// #nosec G115 -- a row index in an in-memory table view
	out.Uint32(uint32(ts.cursor)) // Numerator
	// #nosec G115 -- a row index in an in-memory table view
	out.Uint32(uint32(ts.total())) // Denominator
	return true
}

// ropSeekRowFractional handles RopSeekRowFractional ([MS-OXCTABL] 2.2.2.17): it moves
// the cursor to the fractional position Numerator/Denominator of the table, computed
// as Numerator*total/Denominator. A zero Denominator is an invalid bookmark. The
// response carries no body beyond the return value.
func (s *Session) ropSeekRowFractional(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	numerator, e1 := p.Uint32()
	denominator, e2 := p.Uint32()
	if e1 != nil || e2 != nil {
		return false
	}
	table, ok := s.openTable(out, ropSeekRowFractional, handles, hindex, ecNotSupported)
	if !ok {
		return true
	}
	if denominator == 0 {
		writeErr(out, ropSeekRowFractional, hindex, ecInvalidBookmark)
		return true
	}
	ts := table.table
	// #nosec G115 -- int is 64-bit on every platform this builds for, so the value round-trips exactly
	pos := min(int(uint64(numerator)*uint64(ts.total())/uint64(denominator)), ts.total())
	ts.cursor = pos
	out.Uint8(ropSeekRowFractional)
	out.Uint8(hindex)
	out.Uint32(ecSuccess)
	return true
}

// ropQueryColumnsAll handles RopQueryColumnsAll ([MS-OXCTABL] 2.2.2.3): it returns
// every property tag the table's rows can produce, whatever the current column
// set: the tags stored on the rows plus the ones the table computes, once each
// and in ascending order.
func (s *Session) ropQueryColumnsAll(_ *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	table, ok := s.openTable(out, ropQueryColumnsAll, handles, hindex, ecNotSupported)
	if !ok {
		return true
	}
	tags, err := table.table.allColumns(table.store)
	if err != nil {
		writeErr(out, ropQueryColumnsAll, hindex, ecError)
		return true
	}
	writeBody(out, ropQueryColumnsAll, hindex, func(b *ext.Push) error { return b.PropTags(tags) }) // PropertyTags (PROPTAG_ARRAY)
	return true
}

// allColumns lists every tag the table's rows can produce: the stored tags of its
// base rows and the tags rowProps synthesizes for its kind.
func (t *tableState) allColumns(store *objectstore.Store) ([]mapi.PropTag, error) {
	var tags []mapi.PropTag
	switch t.kind {
	case tableContents, tableHierarchy:
		var err error
		if tags, err = t.storedColumns(store); err != nil {
			return nil, err
		}
	case tableAttachment:
		tags = append(bagTags(t.attachments), mapi.PrAttachNum, mapi.PrRecordKey, mapi.PrMid)
	case tablePermission:
		tags = bagTags(t.permissions)
	case tableRules:
		tags = bagTags(t.rules)
	}
	slices.Sort(tags)
	return slices.Compact(tags), nil
}

// storedColumns lists the columns of a table whose rows live in the store: the
// tags stored on its messages or folders plus the ones the store and rowProps
// compute for them.
func (t *tableState) storedColumns(store *objectstore.Store) ([]mapi.PropTag, error) {
	if store == nil {
		return nil, errNoStore
	}
	if t.kind == tableContents {
		tags, err := store.MessagePropTags(t.messageIDs)
		tags = append(tags, objectstore.ComputedMessageTags...)
		tags = append(tags, mapi.PrMid, mapi.PrFolderID, mapi.PrInstID, mapi.PrInstanceNum,
			mapi.PrRowType, mapi.PrDepth, mapi.PrContentCount, mapi.PrContentUnreadCount, mapi.PrInstanceKey)
		return tags, err
	}
	ids := make([]int64, len(t.folders))
	for i, f := range t.folders {
		ids[i] = f.ID
	}
	tags, err := store.FolderPropTags(ids)
	return append(append(tags, computedFolderTags...), folderIdentityTags...), err
}

// errNoStore reports a store-backed table that is bound to no store.
var errNoStore = errors.New("rop: table has no store")

// bagTags lists the tags of in-memory row bags.
func bagTags(rows []mapi.PropertyValues) []mapi.PropTag {
	var tags []mapi.PropTag
	for _, row := range rows {
		for _, tv := range row {
			tags = append(tags, tv.Tag)
		}
	}
	return tags
}

// ropAbort handles RopAbort ([MS-OXCTABL] 2.2.2.8): it would stop an in-progress
// asynchronous table build. hermEX builds tables synchronously, so there is never an
// operation to abort: the ROP fails with ecUnableToAbort, as Exchange does once the
// build has completed.
func (s *Session) ropAbort(_ *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	_, ok := s.openTable(out, ropAbort, handles, hindex, ecNotSupported)
	if !ok {
		return true
	}
	writeErr(out, ropAbort, hindex, ecUnableToAbort)
	return true
}

// ropFreeBookmark handles RopFreeBookmark ([MS-OXCTABL] 2.2.2.16): it releases a
// bookmark created by RopCreateBookmark. The bookmark blob is hermEX's own opaque
// 2-byte index (the form RopCreateBookmark emits); freeing an unknown or already-freed
// bookmark is a no-op, so the ROP always succeeds once the handle is a table.
func (s *Session) ropFreeBookmark(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	bk, e1 := p.BinShort() // Bookmark
	if e1 != nil {
		return false
	}
	table, ok := s.openTable(out, ropFreeBookmark, handles, hindex, ecError)
	if !ok {
		return true
	}
	ts := table.table
	if len(bk) >= 2 {
		idx := (uint16(bk[0]) << 8) | uint16(bk[1])
		if ts.bookmarks != nil {
			delete(ts.bookmarks, idx)
		}
	}
	out.Uint8(ropFreeBookmark)
	out.Uint8(hindex)
	out.Uint32(ecSuccess)
	return true
}

// ropResetTable handles RopResetTable ([MS-OXCTABL] 2.2.2.14): it returns the table
// to its initial state, clearing the column set, sort order, categorization,
// restriction, bookmarks, and cursor.
func (s *Session) ropResetTable(_ *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	table, ok := s.openTable(out, ropResetTable, handles, hindex, ecError)
	if !ok {
		return true
	}
	table.table.resetState()
	out.Uint8(ropResetTable)
	out.Uint8(hindex)
	out.Uint32(ecSuccess)
	return true
}

// ensureBookmarks makes the bookmark map lazy on first use.
func (ts *tableState) ensureBookmarks() {
	if ts.bookmarks == nil {
		ts.bookmarks = make(map[uint16]tableBookmark)
	}
}

// ropCreateBookmark handles RopCreateBookmark ([MS-OXCTABL] 2.2.2.1): it stores the
// current cursor position under a new bookmark index and returns that index as a
// BinShort. The bookmark persists until freed or invalidated.
func (s *Session) ropCreateBookmark(_ *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	table, ok := s.openTable(out, ropCreateBookmark, handles, hindex, ecError)
	if !ok {
		return true
	}
	bk := table.table.storeBookmarkAt(table.table.cursor)
	writeBody(out, ropCreateBookmark, hindex, func(b *ext.Push) error {
		return b.BinShort(bk)
	})
	return true
}

// ropSeekRowBookmark handles RopSeekRowBookmark ([MS-OXCTABL] 2.2.2.4): it seeks
// relative to a stored bookmark, reporting RowNoLongerVisible when a categorized
// bookmark target is hidden beneath a collapsed header.
func (s *Session) ropSeekRowBookmark(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	bk, e1 := p.BinShort()   // Bookmark
	offset, e2 := p.Uint32() // Offset, signed
	e3 := p.Skip(1)          // WantRowMovedCount
	if e1 != nil || e2 != nil || e3 != nil {
		return false
	}
	table, ok := s.openTable(out, ropSeekRowBookmark, handles, hindex, ecError)
	if !ok {
		return true
	}
	ts := table.table
	ts.ensureBookmarks()
	if len(bk) < 2 {
		writeErr(out, ropSeekRowBookmark, hindex, ecError)
		return true
	}
	idx := (uint16(bk[0]) << 8) | uint16(bk[1])
	stored, ok := ts.bookmarks[idx]
	if !ok {
		writeErr(out, ropSeekRowBookmark, hindex, ecNotFound)
		return true
	}
	origin, rowInvisible := ts.resolveBookmarkOrigin(stored)
	total := ts.total()
	// #nosec G115 -- the signed and unsigned views of the same 32 bits
	off := int32(offset)
	target := min(max(origin+int(off), 0), total)
	ts.cursor = target
	// #nosec G115 -- a row index in an in-memory table view
	sought := int32(target - origin)
	var hasSoughtLess uint8
	if sought != off {
		hasSoughtLess = 1
	}
	out.Uint8(ropSeekRowBookmark)
	out.Uint8(hindex)
	out.Uint32(ecSuccess)
	out.Uint8(rowInvisible)
	out.Uint8(hasSoughtLess)
	// #nosec G115 -- the signed and unsigned views of the same 32 bits
	out.Uint32(uint32(sought))
	return true
}

// childFolders returns a folder's direct children from the store hierarchy.
func childFolders(store *objectstore.Store, parentID int64) ([]objectstore.FolderInfo, error) {
	if store.IsPublic() {
		if list, handled, err := publicStructuralChildren(store, parentID); handled || err != nil {
			return list, err
		}
	}
	all, err := store.ListFolders()
	if err != nil {
		return nil, err
	}
	ipmID := store.IPMSubtreeID()
	var out []objectstore.FolderInfo
	for _, f := range all {
		isChild := f.ParentID != nil && *f.ParentID == parentID
		if f.ParentID == nil {
			isChild = parentID == ipmID
		}
		if isChild {
			out = append(out, f)
		}
	}
	searches, err := store.SearchFolderChildren(parentID)
	if err != nil {
		return nil, err
	}
	return append(out, searches...), nil
}

func publicStructuralChildren(store *objectstore.Store, parentID int64) ([]objectstore.FolderInfo, bool, error) {
	var ids []int64
	switch parentID {
	case int64(mapi.PublicFIDRoot):
		ids = []int64{int64(mapi.PublicFIDIPMSubtree), int64(mapi.PublicFIDNonIPMSubtree)}
	case int64(mapi.PublicFIDNonIPMSubtree):
		ids = []int64{int64(mapi.PublicFIDEFormsRegistry)}
	default:
		return nil, false, nil
	}
	out := make([]objectstore.FolderInfo, 0, len(ids))
	for i := range ids {
		id := ids[i]
		info, ok, err := store.FolderInfoByID(id)
		if err != nil {
			return nil, true, err
		}
		if ok {
			out = append(out, info)
		}
	}
	return out, true, nil
}

func (s *Session) visibleChildFolders(store *objectstore.Store, folders []objectstore.FolderInfo) ([]objectstore.FolderInfo, error) {
	if !store.IsPublic() {
		if caller, delegate := s.delegateCallers[store]; !delegate || caller == "" {
			return folders, nil
		}
	}
	out := make([]objectstore.FolderInfo, 0, len(folders))
	for i := range folders {
		f := folders[i]
		ok, err := s.authorize(store, f.ID, mapi.FrightsVisible)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, f)
		}
	}
	return out, nil
}
