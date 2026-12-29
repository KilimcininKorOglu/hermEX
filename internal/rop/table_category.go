package rop

import (
	"encoding/binary"
	"fmt"
	"hash"
	"hash/fnv"
	"reflect"
	"slices"

	"hermex/internal/ext"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

// Row type values for PidTagRowType ([MS-OXCTABL] 2.2.1.3) and table ROP modes.
const (
	rowTypeLeaf              int32 = 1
	rowTypeEmptyCategory     int32 = 2
	rowTypeExpandedCategory  int32 = 3
	rowTypeCollapsedCategory int32 = 4

	sortFlagAsync   uint8 = 0x01
	sortMaxCategory uint8 = 0x04
	bookmarkCustom  uint8 = 3
)

const collapseStateMagic = "HXCS"

type sortSpec struct {
	tag   mapi.PropTag
	order uint8
}

type tableLeaf struct {
	base      int
	rowID     uint64
	instNum   int32
	hasMVIVal bool
	mviTag    mapi.PropTag
	mviVal    any
	unread    bool
	bag       mapi.PropertyValues
	treeOrd   int
}

type catAnchor struct {
	tag     mapi.PropTag
	present bool
	val     any
}

type categoryNode struct {
	id           uint64
	depth        int32
	keyTag       mapi.PropTag
	keyPresent   bool
	keyVal       any
	hasMax       bool
	maxTag       mapi.PropTag
	maxVal       any
	contentCount int32
	unreadCount  int32
	expanded     bool
	treeOrd      int
	ancestors    []catAnchor
	children     []*categoryNode
	leaves       []tableLeaf
}

type visibleRow struct {
	base      int
	rowID     uint64
	instNum   int32
	hasMVIVal bool
	mviTag    mapi.PropTag
	mviVal    any
	cat       *categoryNode
	treeOrd   int
}

type tableBookmark struct {
	isEnd   bool
	isCat   bool
	baseIdx int
	rowID   uint64
	instNum int32
	treeOrd int
}

// validateSetColumns checks RopSetColumns flags and column tags ([MS-OXCTABL] 3.2.5.2).
func validateSetColumns(flags uint8, cols []mapi.PropTag) (mapi.PropTag, uint32) {
	if flags&^sortFlagAsync != 0 || len(cols) == 0 {
		return 0, ecInvalidParam
	}
	var mviCol mapi.PropTag
	for _, col := range cols {
		pt := col.Type()
		base := pt &^ mapi.MvInstance
		if base == mapi.PtUnspecified || base == mapi.PtError {
			return 0, ecInvalidParam
		}
		if pt&mapi.MvInstance != 0 {
			if pt&mapi.MvFlag == 0 {
				return 0, ecInvalidParam
			}
			if mviCol != 0 && mviCol.ID() != col.ID() {
				return 0, ecNotSupported
			}
			mviCol = col
		}
	}
	return mviCol, ecSuccess
}

// pullSortSpecs reads SortOrder structures and returns them alongside wire framing status.
func pullSortSpecs(p *ext.Pull, count int) ([]sortSpec, bool) {
	specs := make([]sortSpec, 0, count)
	for range count {
		ptype, ea := p.Uint16()
		pid, eb := p.Uint16()
		order, ec := p.Uint8()
		if ea != nil || eb != nil || ec != nil {
			return nil, false
		}
		specs = append(specs, sortSpec{
			tag:   mapi.MakeTag(pid, mapi.PropType(ptype)),
			order: order,
		})
	}
	return specs, true
}

// validateSortSpecs verifies flags, counts, MaximumCategory placement, and MVI usage.
func validateSortSpecs(flags uint8, catCount, expanded uint16, specs []sortSpec) ([]sortKey, uint32) {
	if flags&^sortFlagAsync != 0 {
		return nil, ecInvalidParam
	}
	if int(catCount) > len(specs) || expanded > catCount {
		return nil, ecInvalidParam
	}
	mviCount := 0
	keys := make([]sortKey, 0, len(specs))
	for i, sp := range specs {
		key, isMVI, code := validateOneSortSpec(i, int(catCount), sp)
		if code != ecSuccess {
			return nil, code
		}
		if isMVI {
			mviCount++
			if mviCount > 1 {
				return nil, ecNotSupported
			}
		}
		keys = append(keys, key)
	}
	return keys, ecSuccess
}

func validateOneSortSpec(idx, catCount int, sp sortSpec) (sortKey, bool, uint32) {
	switch sp.order {
	case sortAscend, sortDescend:
	case sortMaxCategory:
		if catCount == 0 || idx != catCount {
			return sortKey{}, false, ecInvalidParam
		}
	default:
		return sortKey{}, false, ecNotSupported
	}
	pt := sp.tag.Type()
	isMV := pt&mapi.MvFlag != 0
	isMVI := pt&mapi.MvInstance != 0
	if isMV != isMVI {
		return sortKey{}, false, ecInvalidParam
	}
	if isMVI && sp.order == sortMaxCategory {
		return sortKey{}, false, ecNotSupported
	}
	if !sortableType(pt &^ mapi.MviFlag) {
		return sortKey{}, false, ecNotSupported
	}
	return sortKey{tag: sp.tag, descending: sp.order == sortDescend, maxCategory: sp.order == sortMaxCategory}, isMVI, ecSuccess
}

// stripMviForStore clears the MvInstance bit so objectstore queries match stored PtMv* tags.
func stripMviForStore(tag mapi.PropTag) mapi.PropTag {
	return tag.WithType(tag.Type() &^ mapi.MvInstance)
}

func stripMviTags(tags []mapi.PropTag) []mapi.PropTag {
	if len(tags) == 0 {
		return nil
	}
	out := make([]mapi.PropTag, len(tags))
	for i, t := range tags {
		out[i] = stripMviForStore(t)
	}
	return out
}

func (t *tableState) activeMviTag() mapi.PropTag {
	for _, k := range t.sortKeys {
		if k.tag.Type()&mapi.MvInstance != 0 {
			return k.tag
		}
	}
	return t.mviColTag
}

func (t *tableState) sortAndCategoryTags() []mapi.PropTag {
	var tags []mapi.PropTag
	for _, k := range t.sortKeys {
		tags = append(tags, stripMviForStore(k.tag))
	}
	if t.mviColTag != 0 {
		tags = append(tags, stripMviForStore(t.mviColTag))
	}
	if t.catCount > 0 {
		tags = append(tags, mapi.PrRead)
	}
	return tags
}

// expandBaseLeaves builds leaf entries, expanding multivalue rows when an MVI column is active.
func (t *tableState) expandBaseLeaves(bags []mapi.PropertyValues) []tableLeaf {
	mviTag := t.activeMviTag()
	storeMviTag := stripMviForStore(mviTag)
	leaves := make([]tableLeaf, 0, len(bags))
	for i, bag := range bags {
		rowID := t.leafRowID(i)
		unread := leafIsUnread(bag)
		if mviTag != 0 {
			if vals := extractMVSlice(bag, storeMviTag); len(vals) > 0 {
				for idx, val := range vals {
					leaves = append(leaves, tableLeaf{
						base: i, rowID: rowID, instNum: int32(idx + 1), // #nosec G115 -- element index
						hasMVIVal: true, mviTag: mviTag, mviVal: val,
						unread: unread, bag: bag,
					})
				}
				continue
			}
		}
		leaves = append(leaves, tableLeaf{base: i, rowID: rowID, instNum: 0, unread: unread, bag: bag})
	}
	return leaves
}

func (t *tableState) leafRowID(base int) uint64 {
	if t.kind == tableContents && base >= 0 && base < len(t.messageIDs) {
		// #nosec G115 -- internal message IDs are positive int64 values
		return uint64(mapi.MakeEIDEx(1, uint64(t.messageIDs[base])))
	}
	return uint64(base + 1) // #nosec G115 -- non-negative slice index
}

func leafIsUnread(bag mapi.PropertyValues) bool {
	v, ok := bag.Get(mapi.PrRead)
	if !ok {
		return true
	}
	read, isBool := v.(bool)
	return !isBool || !read
}

func extractMVSlice(bag mapi.PropertyValues, mvTag mapi.PropTag) []any {
	raw, ok := getAnyMVCharset(bag, mvTag)
	if !ok || raw == nil {
		return nil
	}
	rv := reflect.ValueOf(raw)
	if rv.Kind() != reflect.Slice || rv.Len() == 0 {
		return nil
	}
	vals := make([]any, rv.Len())
	for i := range rv.Len() {
		vals[i] = rv.Index(i).Interface()
	}
	return vals
}

func getAnyMVCharset(bag mapi.PropertyValues, mvTag mapi.PropTag) (any, bool) {
	if v, ok := bag.Get(mvTag); ok {
		return v, true
	}
	switch mvTag.Type() {
	case mapi.PtMvUnicode:
		return bag.Get(mvTag.WithType(mapi.PtMvString8))
	case mapi.PtMvString8:
		return bag.Get(mvTag.WithType(mapi.PtMvUnicode))
	}
	return nil, false
}

func (t *tableState) filterLeaves(store *objectstore.Store, r *mapi.Restriction, leaves []tableLeaf) []tableLeaf {
	if r == nil {
		return leaves
	}
	counts := objectstore.NewCountState()
	kept := make([]tableLeaf, 0, len(leaves))
	for _, lf := range leaves {
		if t.evalRowRestriction(store, lf.base, *r, effectiveLeafBag(lf), counts) {
			kept = append(kept, lf)
		}
	}
	return kept
}

func effectiveLeafBag(lf tableLeaf) mapi.PropertyValues {
	if !lf.hasMVIVal {
		return lf.bag
	}
	bag := slices.Clone(lf.bag)
	singleSlice := reflect.MakeSlice(reflect.SliceOf(reflect.TypeOf(lf.mviVal)), 1, 1)
	singleSlice.Index(0).Set(reflect.ValueOf(lf.mviVal))
	bag.Set(stripMviForStore(lf.mviTag), singleSlice.Interface())
	bag.Set(lf.mviTag, singleSlice.Interface())
	return bag
}

// leafField reads a single-value or MVI-expanded field value from a leaf.
func leafField(lf tableLeaf, tag mapi.PropTag) (any, bool) {
	if lf.hasMVIVal && tag.ID() == lf.mviTag.ID() && tag.Type()&mapi.MvInstance != 0 {
		return lf.mviVal, true
	}
	return lf.bag.GetAnyCharset(tag)
}

func compareLeaves(a, b tableLeaf, keys []sortKey) int {
	for _, k := range keys {
		av, aok := leafField(a, k.tag)
		bv, bok := leafField(b, k.tag)
		if !aok || !bok {
			if c, tie := compareAbsent(aok, bok); !tie {
				return c
			}
			continue
		}
		c := compareValues(av, bv)
		if k.descending {
			c = -c
		}
		if c != 0 {
			return c
		}
	}
	return 0
}

// buildCategorizedView constructs the category hierarchy or flat sorted view.
func (t *tableState) buildCategorizedView(leaves []tableLeaf) {
	if t.catCount == 0 {
		if len(t.sortKeys) > 0 {
			slices.SortStableFunc(leaves, func(a, b tableLeaf) int {
				return compareLeaves(a, b, t.sortKeys)
			})
		}
		t.catRoots = nil
		t.catByID = nil
		rows := make([]visibleRow, len(leaves))
		for i, lf := range leaves {
			rows[i] = leafToVisibleRow(lf, i)
		}
		t.rows = rows
		return
	}
	catKeys, maxKey, leafKeys := splitSortKeys(t.sortKeys, int(t.catCount))
	usedIDs := make(map[uint64]*categoryNode)
	roots := t.groupCategoryLevel(leaves, 0, catKeys, maxKey, leafKeys, nil, usedIDs)
	nextOrd := 0
	assignTreeOrdinals(roots, &nextOrd)
	t.catRoots = roots
	t.catByID = usedIDs
	t.refreshVisibleRows()
}

func splitSortKeys(keys []sortKey, catCount int) (catKeys []sortKey, maxKey *sortKey, leafKeys []sortKey) {
	catKeys = keys[:catCount]
	rest := keys[catCount:]
	if len(rest) > 0 && rest[0].maxCategory {
		mk := rest[0]
		maxKey = &mk
		rest = rest[1:]
	}
	return catKeys, maxKey, rest
}

func (t *tableState) groupCategoryLevel(
	leaves []tableLeaf,
	depth int,
	catKeys []sortKey,
	maxKey *sortKey,
	leafKeys []sortKey,
	ancestors []catAnchor,
	usedIDs map[uint64]*categoryNode,
) []*categoryNode {
	if len(leaves) == 0 {
		return nil
	}
	ck := catKeys[depth]
	sorted := slices.Clone(leaves)
	slices.SortStableFunc(sorted, func(a, b tableLeaf) int {
		return compareFieldAsc(a, b, ck.tag)
	})
	groups := partitionEqualGroups(sorted, ck.tag)
	isLastCat := depth+1 == len(catKeys)
	var nodes []*categoryNode
	for _, grp := range groups {
		node := t.newCategoryNode(grp, depth, ck, maxKey, leafKeys, ancestors, isLastCat, usedIDs, catKeys)
		nodes = append(nodes, node)
	}
	orderSiblingCategories(nodes, ck.descending, maxKey != nil && isLastCat)
	return nodes
}

func (t *tableState) newCategoryNode(
	grp []tableLeaf,
	depth int,
	ck sortKey,
	maxKey *sortKey,
	leafKeys []sortKey,
	ancestors []catAnchor,
	isLastCat bool,
	usedIDs map[uint64]*categoryNode,
	catKeys []sortKey,
) *categoryNode {
	kv, kPresent := leafField(grp[0], ck.tag)
	chain := append(slices.Clone(ancestors), catAnchor{tag: ck.tag, present: kPresent, val: kv})
	id := allocateCategoryID(depth, chain, usedIDs)
	node := &categoryNode{
		id:           id,
		depth:        int32(depth), // #nosec G115 -- depth bounded by SortOrderCount
		keyTag:       ck.tag,
		keyPresent:   kPresent,
		keyVal:       kv,
		contentCount: int32(len(grp)), // #nosec G115 -- in-memory slice length
		unreadCount:  countUnreadLeaves(grp),
		expanded:     depth < int(t.expandedCount),
		ancestors:    chain,
	}
	usedIDs[id] = node
	if isLastCat && maxKey != nil {
		node.maxTag = maxKey.tag
		node.maxVal, node.hasMax = computeMaxValue(grp, maxKey.tag)
	}
	if !isLastCat {
		node.children = t.groupCategoryLevel(grp, depth+1, catKeys, maxKey, leafKeys, chain, usedIDs)
		return node
	}
	orderedLeaves := slices.Clone(grp)
	if len(leafKeys) > 0 {
		slices.SortStableFunc(orderedLeaves, func(a, b tableLeaf) int {
			return compareLeaves(a, b, leafKeys)
		})
	}
	node.leaves = orderedLeaves
	return node
}

func compareFieldAsc(a, b tableLeaf, tag mapi.PropTag) int {
	av, aok := leafField(a, tag)
	bv, bok := leafField(b, tag)
	if !aok || !bok {
		c, tie := compareAbsent(aok, bok)
		if tie {
			return 0
		}
		return c
	}
	return compareValues(av, bv)
}

func partitionEqualGroups(sorted []tableLeaf, tag mapi.PropTag) [][]tableLeaf {
	var groups [][]tableLeaf
	start := 0
	for i := 1; i < len(sorted); i++ {
		if compareFieldAsc(sorted[start], sorted[i], tag) != 0 {
			groups = append(groups, sorted[start:i])
			start = i
		}
	}
	groups = append(groups, sorted[start:])
	return groups
}

func orderSiblingCategories(nodes []*categoryNode, descending, byMax bool) {
	slices.SortStableFunc(nodes, func(a, b *categoryNode) int {
		if byMax {
			if c := compareOptValues(a.hasMax, a.maxVal, b.hasMax, b.maxVal, descending); c != 0 {
				return c
			}
		}
		return compareOptValues(a.keyPresent, a.keyVal, b.keyPresent, b.keyVal, descending)
	})
}

func compareOptValues(aok bool, av any, bok bool, bv any, descending bool) int {
	if !aok || !bok {
		c, tie := compareAbsent(aok, bok)
		if tie {
			return 0
		}
		return c
	}
	c := compareValues(av, bv)
	if descending {
		return -c
	}
	return c
}

func countUnreadLeaves(leaves []tableLeaf) int32 {
	var n int32
	for _, lf := range leaves {
		if lf.unread {
			n++
		}
	}
	return n
}

func computeMaxValue(leaves []tableLeaf, tag mapi.PropTag) (any, bool) {
	var best any
	found := false
	for _, lf := range leaves {
		v, ok := leafField(lf, tag)
		if !ok {
			continue
		}
		if !found || compareValues(v, best) > 0 {
			best = v
			found = true
		}
	}
	return best, found
}

func writeFNV(h hash.Hash64, data []byte) {
	n, err := h.Write(data)
	if err != nil || n != len(data) {
		panic(fmt.Errorf("rop: hash write failed (%d/%d): %w", n, len(data), err))
	}
}

func allocateCategoryID(depth int, chain []catAnchor, used map[uint64]*categoryNode) uint64 {
	h := fnv.New64a()
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], uint64(depth)) // #nosec G115 -- depth >= 0
	writeFNV(h, buf[:])
	for _, a := range chain {
		binary.LittleEndian.PutUint16(buf[:2], a.tag.ID())
		buf[2] = 0
		if a.present {
			buf[2] = 1
		}
		writeFNV(h, buf[:3])
		if a.present {
			writeFNV(h, fmt.Appendf(nil, "%T:%v", a.val, a.val))
		}
	}
	id := h.Sum64() | (uint64(1) << 63)
	for used[id] != nil || id == 0 {
		id++
		id |= uint64(1) << 63
	}
	return id
}

func assignTreeOrdinals(nodes []*categoryNode, nextOrd *int) {
	for _, n := range nodes {
		n.treeOrd = *nextOrd
		*nextOrd++
		if len(n.children) > 0 {
			assignTreeOrdinals(n.children, nextOrd)
			continue
		}
		for i := range n.leaves {
			n.leaves[i].treeOrd = *nextOrd
			*nextOrd++
		}
	}
}

func leafToVisibleRow(lf tableLeaf, ord int) visibleRow {
	return visibleRow{
		base: lf.base, rowID: lf.rowID, instNum: lf.instNum,
		hasMVIVal: lf.hasMVIVal, mviTag: lf.mviTag, mviVal: lf.mviVal,
		treeOrd: ord,
	}
}

func (t *tableState) refreshVisibleRows() {
	rows := make([]visibleRow, 0, len(t.catByID)+t.baseCount())
	rows = appendVisibleCategory(rows, t.catRoots)
	t.rows = rows
}

func appendVisibleCategory(rows []visibleRow, nodes []*categoryNode) []visibleRow {
	for _, n := range nodes {
		rows = append(rows, visibleRow{base: -1, rowID: n.id, instNum: 0, cat: n, treeOrd: n.treeOrd})
		if !n.expanded {
			continue
		}
		if len(n.children) > 0 {
			rows = appendVisibleCategory(rows, n.children)
			continue
		}
		for _, lf := range n.leaves {
			rows = append(rows, leafToVisibleRow(lf, lf.treeOrd))
		}
	}
	return rows
}

func instanceKeyBytes(id uint64, instNum int32) []byte {
	key := make([]byte, 12)
	binary.LittleEndian.PutUint64(key[0:8], id)
	binary.LittleEndian.PutUint32(key[8:12], uint32(instNum)) // #nosec G115 -- signed/unsigned wire view
	return key
}

func catRowType(cat *categoryNode) int32 {
	if cat.contentCount == 0 {
		return rowTypeEmptyCategory
	}
	if cat.expanded {
		return rowTypeExpandedCategory
	}
	return rowTypeCollapsedCategory
}

func setWithCharset(props *mapi.PropertyValues, tag mapi.PropTag, val any) {
	props.Set(tag, val)
	if tag.Type()&mapi.MvInstance != 0 {
		scalarTag := tag.WithType(tag.Type().Base() &^ mapi.MvInstance)
		props.Set(scalarTag, val)
		if sib, ok := mapi.CharsetSiblingTag(scalarTag); ok {
			props.Set(sib, val)
		}
		return
	}
	if sib, ok := mapi.CharsetSiblingTag(tag); ok {
		props.Set(sib, val)
	}
}

func (t *tableState) categoryRow(cat *categoryNode) mapi.PropertyValues {
	var props mapi.PropertyValues
	props.Set(mapi.PrFolderID, int64(mapi.MakeEIDEx(1, uint64(t.folderID)))) // #nosec G115 -- signed/unsigned store id view
	props.Set(mapi.PrInstID, int64(cat.id))                                  // #nosec G115 -- signed/unsigned wire EID view
	props.Set(mapi.PrInstanceNum, int32(0))
	props.Set(mapi.PrRowType, catRowType(cat))
	props.Set(mapi.PrDepth, cat.depth)
	props.Set(mapi.PrContentCount, cat.contentCount)
	props.Set(mapi.PrContentUnreadCount, cat.unreadCount)
	props.Set(mapi.PrInstanceKey, instanceKeyBytes(cat.id, 0))
	for _, a := range cat.ancestors {
		if a.present {
			setWithCharset(&props, a.tag, a.val)
		}
	}
	if cat.hasMax {
		setWithCharset(&props, cat.maxTag, cat.maxVal)
	}
	return props
}

func (t *tableState) messageLeafRow(store *objectstore.Store, vr visibleRow, cols []mapi.PropTag) (mapi.PropertyValues, error) {
	mid := t.messageIDs[vr.base]
	storeCols := stripMviTags(cols)
	props, err := messageProps(store, mid, storeCols)
	if err != nil {
		return nil, err
	}
	if t.publicReadSet != nil {
		applyPublicReadOverlay(&props, t.publicReadSet[mid])
	}
	t.applyLeafMetadata(&props, vr, mid, cols)
	return props, nil
}

func (t *tableState) applyLeafMetadata(props *mapi.PropertyValues, vr visibleRow, mid int64, cols []mapi.PropTag) {
	eid := uint64(mapi.MakeEIDEx(1, uint64(mid))) // #nosec G115 -- non-negative store id
	setIfRequested := func(tag mapi.PropTag, val any) {
		if slices.Contains(cols, tag) {
			props.Set(tag, val)
		}
	}
	setIfRequested(mapi.PrMid, int64(eid))                                        // #nosec G115 -- signed/unsigned wire view
	setIfRequested(mapi.PrFolderID, int64(mapi.MakeEIDEx(1, uint64(t.folderID)))) // #nosec G115 -- signed/unsigned wire view
	setIfRequested(mapi.PrInstID, int64(eid))                                     // #nosec G115 -- signed/unsigned wire view
	setIfRequested(mapi.PrInstanceNum, vr.instNum)
	setIfRequested(mapi.PrRowType, rowTypeLeaf)
	setIfRequested(mapi.PrDepth, int32(t.catCount)) // #nosec G115 -- bounded by SortOrderCount
	setIfRequested(mapi.PrInstanceKey, instanceKeyBytes(eid, vr.instNum))
	applyLeafMVI(props, vr, cols)
}

func applyLeafMVI(props *mapi.PropertyValues, vr visibleRow, cols []mapi.PropTag) {
	if !vr.hasMVIVal {
		return
	}
	for _, col := range cols {
		if col.ID() == vr.mviTag.ID() && col.Type()&mapi.MvInstance != 0 {
			props.Set(col, vr.mviVal)
		}
	}
}

func (t *tableState) sortSignature() uint64 {
	h := fnv.New64a()
	var buf [8]byte
	binary.LittleEndian.PutUint16(buf[0:2], uint16(len(t.sortKeys))) // #nosec G115 -- bounded count
	binary.LittleEndian.PutUint16(buf[2:4], t.catCount)
	binary.LittleEndian.PutUint32(buf[4:8], uint32(t.mviColTag))
	writeFNV(h, buf[:8])
	for _, k := range t.sortKeys {
		binary.LittleEndian.PutUint32(buf[0:4], uint32(k.tag))
		buf[4] = 0
		if k.descending {
			buf[4] |= 0x01
		}
		if k.maxCategory {
			buf[4] |= 0x02
		}
		writeFNV(h, buf[:5])
	}
	return h.Sum64()
}

func (t *tableState) restrictionSignature() uint64 {
	if t.restriction == nil {
		return 0
	}
	p := ext.NewPush(ext.FlagUTF16)
	if err := p.Restriction(*t.restriction); err != nil {
		return 0
	}
	h := fnv.New64a()
	writeFNV(h, p.Bytes())
	return h.Sum64()
}

func (t *tableState) encodeCollapseState(rowID uint64, instNum uint32) []byte {
	ids := make([]uint64, 0, len(t.catByID))
	for id := range t.catByID {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	p := ext.NewPush(ext.FlagUTF16)
	p.Raw([]byte(collapseStateMagic))
	p.Uint8(1)
	p.Uint64(t.sortSignature())
	p.Uint64(t.restrictionSignature())
	p.Uint64(rowID)
	p.Uint32(instNum)
	p.Uint32(uint32(len(ids))) // #nosec G115 -- map length
	for _, id := range ids {
		p.Uint64(id)
		var exp uint8
		if t.catByID[id].expanded {
			exp = 1
		}
		p.Uint8(exp)
	}
	return p.Bytes()
}

type decodedCollapseState struct {
	rowID   uint64
	instNum int32
	states  map[uint64]bool
}

func (t *tableState) decodeCollapseState(raw []byte) (decodedCollapseState, bool) {
	var out decodedCollapseState
	p := ext.NewPull(raw, ext.FlagUTF16)
	rowID, instNum, cnt, ok := t.pullCollapseStateHeader(p)
	if !ok {
		return out, false
	}
	states, ok := pullCollapseStateEntries(p, cnt)
	if !ok || p.Remaining() != 0 {
		return out, false
	}
	out.rowID = rowID
	out.instNum = int32(instNum) // #nosec G115 -- wire int32 view
	out.states = states
	return out, true
}

func (t *tableState) pullCollapseStateHeader(p *ext.Pull) (rowID uint64, instNum, cnt uint32, ok bool) {
	// 4 (magic) + 1 (version) + 8 (sortSig) + 8 (resSig) + 8 (rowID) + 4 (instNum) + 4 (count) = 37 bytes.
	hdr, err := p.Raw(37)
	if err != nil {
		return 0, 0, 0, false
	}
	sortSig := binary.LittleEndian.Uint64(hdr[5:13])
	resSig := binary.LittleEndian.Uint64(hdr[13:21])
	if string(hdr[0:4]) != collapseStateMagic || hdr[4] != 1 || sortSig != t.sortSignature() || resSig != t.restrictionSignature() {
		return 0, 0, 0, false
	}
	cnt = binary.LittleEndian.Uint32(hdr[33:37])
	// #nosec G115 -- cnt and p.Remaining() are validated non-negative bounds
	if uint64(cnt) > uint64(p.Remaining()/9) {
		return 0, 0, 0, false
	}
	return binary.LittleEndian.Uint64(hdr[21:29]), binary.LittleEndian.Uint32(hdr[29:33]), cnt, true
}

func pullCollapseStateEntries(p *ext.Pull, cnt uint32) (map[uint64]bool, bool) {
	states := make(map[uint64]bool, int(cnt))
	for range int(cnt) {
		id, ea := p.Uint64()
		exp, eb := p.Uint8()
		if ea != nil || eb != nil || exp > 1 {
			return nil, false
		}
		states[id] = exp == 1
	}
	return states, true
}

func (t *tableState) findCategoryHeaderIndex(catID uint64) int {
	for i, r := range t.rows {
		if r.cat != nil && r.cat.id == catID {
			return i
		}
	}
	return -1
}

// ropExpandRow handles RopExpandRow ([MS-OXCTABL] 2.2.2.17): expands a collapsed
// category header row and returns up to MaxRowCount expanded rows.
func (s *Session) ropExpandRow(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	maxRows, e1 := p.Uint16()
	catID, e2 := p.Uint64()
	if e1 != nil || e2 != nil {
		return false
	}
	table, ok := s.openStoreTable(out, ropExpandRow, handles, hindex)
	if !ok {
		return true
	}
	ts := table.table
	hdrIdx, code := validateExpandTarget(ts, maxRows, catID)
	if code != ecSuccess {
		writeErr(out, ropExpandRow, hindex, code)
		return true
	}
	prevTotal := len(ts.rows)
	ts.rows[hdrIdx].cat.expanded = true
	ts.refreshVisibleRows()
	added := len(ts.rows) - prevTotal
	if ts.cursor > hdrIdx {
		ts.cursor += added
	}
	retCount := min(int(maxRows), added)
	rowsBuf, err := encodeExpandedRows(ts, table.store, hdrIdx, retCount)
	if err != nil {
		writeErr(out, ropExpandRow, hindex, ecError)
		return true
	}
	out.Uint8(ropExpandRow)
	out.Uint8(hindex)
	out.Uint32(ecSuccess)
	out.Uint32(uint32(added))    // #nosec G115 -- non-negative row delta
	out.Uint16(uint16(retCount)) // #nosec G115 -- bounded by maxRows (uint16)
	out.Raw(rowsBuf.Bytes())
	return true
}

func validateExpandTarget(ts *tableState, maxRows uint16, catID uint64) (int, uint32) {
	if maxRows > 0 && ts.columns == nil {
		return -1, ecNullObject
	}
	if ts.kind != tableContents || ts.catCount == 0 {
		return -1, ecNotSupported
	}
	hdrIdx := ts.findCategoryHeaderIndex(catID)
	if hdrIdx < 0 {
		return -1, ecNotFound
	}
	if ts.rows[hdrIdx].cat.expanded {
		return -1, ecNotCollapsed
	}
	return hdrIdx, ecSuccess
}

func encodeExpandedRows(ts *tableState, store *objectstore.Store, hdrIdx, retCount int) (*ext.Push, error) {
	idxs := make([]int, retCount)
	for i := range retCount {
		idxs[i] = hdrIdx + 1 + i
	}
	return ts.encodeRows(store, idxs)
}

// ropCollapseRow handles RopCollapseRow ([MS-OXCTABL] 2.2.2.18): collapses an
// expanded category header row and adjusts the table cursor.
func (s *Session) ropCollapseRow(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	catID, e1 := p.Uint64()
	if e1 != nil {
		return false
	}
	table, ok := s.openStoreTable(out, ropCollapseRow, handles, hindex)
	if !ok {
		return true
	}
	ts := table.table
	if ts.kind != tableContents || ts.catCount == 0 {
		writeErr(out, ropCollapseRow, hindex, ecNotSupported)
		return true
	}
	hdrIdx := ts.findCategoryHeaderIndex(catID)
	if hdrIdx < 0 {
		writeErr(out, ropCollapseRow, hindex, ecNotFound)
		return true
	}
	cat := ts.rows[hdrIdx].cat
	if !cat.expanded {
		writeErr(out, ropCollapseRow, hindex, ecNotExpanded)
		return true
	}
	prevTotal := len(ts.rows)
	cat.expanded = false
	ts.refreshVisibleRows()
	removed := prevTotal - len(ts.rows)
	adjustCursorOnCollapse(ts, hdrIdx, removed)
	out.Uint8(ropCollapseRow)
	out.Uint8(hindex)
	out.Uint32(ecSuccess)
	out.Uint32(uint32(removed)) // #nosec G115 -- non-negative row delta
	return true
}

func adjustCursorOnCollapse(ts *tableState, hdrIdx, removed int) {
	if ts.cursor > hdrIdx && ts.cursor <= hdrIdx+removed {
		ts.cursor = hdrIdx
		return
	}
	if ts.cursor > hdrIdx+removed {
		ts.cursor -= removed
	}
}

// ropGetCollapseState handles RopGetCollapseState ([MS-OXCTABL] 2.2.2.19):
// snapshots the categorized table's expand/collapse state and target cursor.
func (s *Session) ropGetCollapseState(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	rowID, e1 := p.Uint64()
	instNum, e2 := p.Uint32()
	if e1 != nil || e2 != nil {
		return false
	}
	table, ok := s.openTable(out, ropGetCollapseState, handles, hindex, ecError)
	if !ok {
		return true
	}
	ts := table.table
	if ts.kind != tableContents || ts.catCount == 0 {
		writeErr(out, ropGetCollapseState, hindex, ecNotSupported)
		return true
	}
	blob := ts.encodeCollapseState(rowID, instNum)
	writeBody(out, ropGetCollapseState, hindex, func(b *ext.Push) error { return b.BinShort(blob) })
	return true
}

// ropSetCollapseState handles RopSetCollapseState ([MS-OXCTABL] 2.2.2.20):
// restores expand/collapse states from a CollapseState blob and returns a bookmark.
func (s *Session) ropSetCollapseState(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	raw, e1 := p.BinShort()
	if e1 != nil {
		return false
	}
	table, ok := s.openTable(out, ropSetCollapseState, handles, hindex, ecError)
	if !ok {
		return true
	}
	ts := table.table
	if ts.kind != tableContents || ts.catCount == 0 {
		writeErr(out, ropSetCollapseState, hindex, ecNotSupported)
		return true
	}
	decoded, valid := ts.decodeCollapseState(raw)
	if !valid {
		writeErr(out, ropSetCollapseState, hindex, ecInvalidParam)
		return true
	}
	for id, exp := range decoded.states {
		if node, exists := ts.catByID[id]; exists {
			node.expanded = exp
		}
	}
	ts.refreshVisibleRows()
	target := max(ts.findVisibleRowByIdentity(decoded.rowID, decoded.instNum), 0)
	ts.cursor = target
	bkBytes := ts.storeBookmarkAt(target)
	writeBody(out, ropSetCollapseState, hindex, func(b *ext.Push) error { return b.BinShort(bkBytes) })
	return true
}

func (t *tableState) findVisibleRowByIdentity(rowID uint64, instNum int32) int {
	for i, r := range t.rows {
		if r.rowID == rowID && r.instNum == instNum {
			return i
		}
	}
	return -1
}

func (t *tableState) storeBookmarkAt(pos int) []byte {
	t.ensureBookmarks()
	idx := t.nextBookmark
	t.nextBookmark++
	t.bookmarks[idx] = t.snapshotBookmarkAt(pos)
	return []byte{byte(idx >> 8), byte(idx & 0xFF)}
}

func (t *tableState) snapshotBookmarkAt(pos int) tableBookmark {
	total := t.total()
	if pos >= total {
		ord := total
		if len(t.rows) > 0 {
			ord = t.rows[len(t.rows)-1].treeOrd + 1
		}
		return tableBookmark{isEnd: true, treeOrd: ord}
	}
	if t.rows != nil {
		r := t.rows[pos]
		return tableBookmark{
			isCat: r.cat != nil, baseIdx: r.base, rowID: r.rowID, instNum: r.instNum, treeOrd: r.treeOrd,
		}
	}
	return tableBookmark{baseIdx: pos, rowID: t.leafRowID(pos), instNum: 0, treeOrd: pos}
}

func (t *tableState) resolveBookmarkOrigin(bk tableBookmark) (origin int, invisible uint8) {
	if bk.isEnd {
		return t.total(), 0
	}
	if t.rows == nil {
		return min(bk.baseIdx, t.total()), 0
	}
	for i, r := range t.rows {
		if (r.cat != nil) == bk.isCat && r.rowID == bk.rowID && r.instNum == bk.instNum {
			return i, 0
		}
	}
	for i, r := range t.rows {
		if r.treeOrd >= bk.treeOrd {
			return i, 1
		}
	}
	return len(t.rows), 1
}

func (t *tableState) resetState() {
	t.columns = nil
	t.sortKeys = nil
	t.catCount = 0
	t.expandedCount = 0
	t.mviColTag = 0
	t.catRoots = nil
	t.catByID = nil
	t.restriction = nil
	t.rows = nil
	t.bookmarks = nil
	t.cursor = 0
	t.syncViewIDs()
}
