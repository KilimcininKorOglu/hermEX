package rop

import (
	"errors"
	"hash/fnv"
	"slices"

	"hermex/internal/ext"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

const maxRowDiffEvents = 32

// tableSignal is an open table's change baseline: the number of rows its folder
// held and the highest modification counter among them, both read in one
// aggregate query.
type tableSignal struct {
	count  int
	marker uint64
}

// readTableSignal reads the current baseline for one notifying table: the child
// folders for a hierarchy table, the messages of the live or the soft-deleted
// side for a contents table.
func readTableSignal(o *object) (tableSignal, error) {
	if o.table.kind == tableHierarchy {
		count, marker, err := o.store.FolderChildSignal(o.table.folderID)
		return tableSignal{count: count, marker: marker}, err
	}
	count, marker, err := o.store.FolderContentSignalEx(o.table.folderID, o.table.softDeleted, o.table.associated)
	return tableSignal{count: count, marker: marker}, err
}

// enqueueTableChanges polls every open contents and hierarchy table and queues
// row-level (TABLE_ROW_*) or whole-table (TABLE_CHANGED) events. Tables are
// visited in handle order for a deterministic batch.
func (s *Session) enqueueTableChanges() {
	tables := make([]uint32, 0)
	for h, o := range s.handles {
		if o.kind == kindTable && o.store != nil && o.table != nil && o.table.notify {
			tables = append(tables, h)
		}
	}
	slices.Sort(tables)
	for i := range tables {
		h := tables[i]
		s.pollTable(h, s.handles[h])
	}
}

// pollTable compares one table's folder against the table's baseline and queues
// TABLE_ROW_ADDED/DELETED/MODIFIED for flat tables with columns, or TABLE_CHANGED
// otherwise. A table with no baseline yet seeds one here and emits nothing.
func (s *Session) pollTable(handle uint32, o *object) {
	cur, err := readTableSignal(o)
	if err != nil {
		return
	}
	prev := o.table.signal
	if prev == nil {
		if s.seedTableBaseline(o) == nil {
			o.table.signal = &cur
		}
		return
	}
	if *prev == cur {
		return
	}
	if !o.table.supportsRowDiff() {
		o.table.signal = &cur
		s.queueTableChanged(handle, o.table.logonID)
		return
	}
	if s.pollTableRows(handle, o) {
		o.table.signal = &cur
	}
}

func (s *Session) queueTableChanged(handle uint32, logonID uint8) {
	s.pending = append(s.pending, queuedNotify{
		handle:  handle,
		logonID: logonID,
		n:       notification{flags: fnevTableModified, tableEvent: tableChanged},
	})
}

func (t *tableState) supportsRowDiff() bool {
	if t.kind != tableContents && t.kind != tableHierarchy {
		return false
	}
	return len(t.columns) > 0 && t.catCount == 0 && t.mviColTag == 0
}

func (t *tableState) entityIDForBase(base int) int64 {
	if base < 0 {
		return 0
	}
	if t.kind == tableHierarchy {
		return t.folders[base].ID
	}
	return t.messageIDs[base]
}

func (t *tableState) visibleEntityIDs() []int64 {
	if (t.kind != tableContents && t.kind != tableHierarchy) || t.catCount > 0 || t.mviColTag != 0 {
		return nil
	}
	n := t.total()
	ids := make([]int64, n)
	for i := range n {
		ids[i] = t.entityIDForBase(t.baseIndex(i))
	}
	return ids
}

func (s *Session) seedTableBaseline(o *object) error {
	ts := o.table
	cn, supported, err := s.snapshotTableCN(o)
	if err != nil || !supported {
		return err
	}
	ts.rowCN = cn
	ts.viewIDs = ts.visibleEntityIDs()
	return nil
}

func (s *Session) snapshotTableCN(o *object) (map[int64]uint64, bool, error) {
	ts := o.table
	if ts.kind == tableHierarchy {
		cn, err := hierarchyRowCN(o.store, ts.folders)
		return cn, err == nil, err
	}
	if ts.kind != tableContents || ts.softDeleted {
		return nil, false, nil
	}
	if ts.associated {
		cn, err := o.store.FolderAssociatedChangeNumbers(ts.folderID)
		return cn, err == nil, err
	}
	isSearch, err := o.store.IsSearchFolder(ts.folderID)
	if err != nil && !errors.Is(err, objectstore.ErrNotFound) {
		return nil, false, err
	}
	if isSearch {
		return nil, false, nil
	}
	cn, err := o.store.FolderMessageChangeNumbers(ts.folderID)
	if err != nil {
		return nil, false, err
	}
	return filterSnapshot(cn, s.delegatePrivateFilter(o.store)), true, nil
}

func (s *Session) pollTableRows(handle uint32, o *object) bool {
	ts := o.table
	oldIDs := ts.viewIDs
	oldCN := ts.rowCN
	oldCursor := ts.cursor

	curCN, ok, err := s.refreshTableBase(o)
	if err != nil {
		return false
	}
	if !ok {
		s.queueTableChanged(handle, ts.logonID)
		return true
	}
	if oldIDs == nil {
		oldIDs = ts.visibleEntityIDs()
	}
	var cursorID int64
	if oldCursor >= 0 && oldCursor < len(oldIDs) {
		cursorID = oldIDs[oldCursor]
	}
	if err := ts.rebuildView(o.store); err != nil {
		return false
	}
	newIDs := ts.visibleEntityIDs()
	restoreTableCursor(ts, oldCursor, oldIDs, newIDs, cursorID)
	events, ok := buildRowDiffEvents(o.store, ts, oldIDs, oldCN, newIDs, curCN)
	ts.viewIDs = newIDs
	ts.rowCN = curCN
	if !ok {
		s.queueTableChanged(handle, ts.logonID)
		return true
	}
	for i := range events {
		s.pending = append(s.pending, queuedNotify{handle: handle, logonID: ts.logonID, n: events[i]})
	}
	return true
}

func (s *Session) refreshTableBase(o *object) (map[int64]uint64, bool, error) {
	ts := o.table
	if ts.kind == tableHierarchy {
		return s.refreshHierarchyTableBase(o)
	}
	if ts.softDeleted {
		return nil, false, nil
	}
	if ts.associated {
		return s.refreshAssociatedTableBase(o)
	}
	isSearch, err := o.store.IsSearchFolder(ts.folderID)
	if err != nil && !errors.Is(err, objectstore.ErrNotFound) {
		return nil, false, err
	}
	if isSearch {
		return nil, false, nil
	}
	ids, err := o.store.ListMessageIDs(ts.folderID)
	if err != nil {
		return nil, false, err
	}
	ids, err = s.filterDelegatePrivateIDs(o.store, ids)
	if err != nil {
		return nil, false, err
	}
	rawCN, err := o.store.FolderMessageChangeNumbers(ts.folderID)
	if err != nil {
		return nil, false, err
	}
	ts.messageIDs = ids
	ts.publicReadSet = s.publicReadFlagSet(o.store)
	return filterSnapshot(rawCN, s.delegatePrivateFilter(o.store)), true, nil
}

func (s *Session) refreshAssociatedTableBase(o *object) (map[int64]uint64, bool, error) {
	ts := o.table
	ids, err := o.store.ListAssociatedIDs(ts.folderID)
	if err != nil {
		return nil, false, err
	}
	rawCN, err := o.store.FolderAssociatedChangeNumbers(ts.folderID)
	if err != nil {
		return nil, false, err
	}
	ts.messageIDs = ids
	return rawCN, true, nil
}

func (s *Session) refreshHierarchyTableBase(o *object) (map[int64]uint64, bool, error) {
	ts := o.table
	children, err := childFolders(o.store, ts.folderID)
	if err != nil {
		return nil, false, err
	}
	children, err = s.visibleChildFolders(o.store, children)
	if err != nil {
		return nil, false, err
	}
	curCN, err := hierarchyRowCN(o.store, children)
	if err != nil {
		return nil, false, err
	}
	ts.folders = children
	return curCN, true, nil
}

func hierarchyRowCN(store *objectstore.Store, folders []objectstore.FolderInfo) (map[int64]uint64, error) {
	out := make(map[int64]uint64, len(folders))
	for i := range folders {
		f := folders[i]
		total, unread, err := store.CountMessages(f.ID)
		if err != nil {
			return nil, err
		}
		h := fnv.New64a()
		if _, wErr := h.Write([]byte(f.DisplayName)); wErr != nil {
			return nil, wErr
		}
		// #nosec G115 -- non-negative counts combined with name hash for change detection
		digest := h.Sum64() ^ (uint64(total) << 32) ^ uint64(unread)
		out[f.ID] = digest
	}
	return out, nil
}

func restoreTableCursor(ts *tableState, oldCursor int, oldIDs, newIDs []int64, cursorID int64) {
	if oldCursor >= len(oldIDs) && oldCursor > 0 {
		ts.cursor = len(newIDs)
		return
	}
	if cursorID != 0 {
		if idx := slices.Index(newIDs, cursorID); idx >= 0 {
			ts.cursor = idx
			return
		}
	}
	ts.cursor = min(oldCursor, len(newIDs))
}

type rowChangeKind uint8

const (
	rowChangeAdd rowChangeKind = iota + 1
	rowChangeMod
)

type rowUpsert struct {
	idx  int
	id   int64
	kind rowChangeKind
}

func buildRowDiffEvents(store *objectstore.Store, ts *tableState, oldIDs []int64, oldCN map[int64]uint64, newIDs []int64, curCN map[int64]uint64) ([]notification, bool) {
	deletes, upserts := diffTableRows(oldIDs, oldCN, newIDs, curCN)
	if len(deletes)+len(upserts) > maxRowDiffEvents {
		return nil, false
	}
	flags := tableEventFlags(ts.kind)
	var events []notification
	events = appendRowDeleteEvents(events, flags, ts, deletes)
	events, err := appendRowUpsertEvents(events, store, flags, ts, newIDs, upserts)
	if err != nil {
		return nil, false
	}
	return events, true
}

func diffTableRows(oldIDs []int64, oldCN map[int64]uint64, newIDs []int64, curCN map[int64]uint64) (deletes []int64, upserts []rowUpsert) {
	oldSet := make(map[int64]bool, len(oldIDs))
	for i := range oldIDs {
		oldSet[oldIDs[i]] = true
	}
	newSet := make(map[int64]bool, len(newIDs))
	for i := range newIDs {
		newSet[newIDs[i]] = true
	}
	for i := range oldIDs {
		id := oldIDs[i]
		if !newSet[id] {
			deletes = append(deletes, id)
		}
	}
	for i, id := range newIDs {
		if !oldSet[id] {
			upserts = append(upserts, rowUpsert{idx: i, id: id, kind: rowChangeAdd})
		} else if curCN[id] != oldCN[id] {
			upserts = append(upserts, rowUpsert{idx: i, id: id, kind: rowChangeMod})
		}
	}
	return deletes, upserts
}

func tableEventFlags(kind tableKind) uint16 {
	if kind == tableContents {
		return fnevTableModified | nfByMessage
	}
	return fnevTableModified
}

func rowIDsForEntity(ts *tableState, id int64) (rowFID, rowMID uint64) {
	if ts.kind == tableHierarchy {
		// #nosec G115 -- store id round-trips into uint64 wire EID
		return uint64(mapi.MakeEIDEx(1, uint64(id))), 0
	}
	// #nosec G115 -- store id round-trips into uint64 wire EID
	return uint64(mapi.MakeEIDEx(1, uint64(ts.folderID))), uint64(mapi.MakeEIDEx(1, uint64(id)))
}

func appendRowDeleteEvents(out []notification, flags uint16, ts *tableState, deletes []int64) []notification {
	for i := range deletes {
		rowFID, rowMID := rowIDsForEntity(ts, deletes[i])
		out = append(out, notification{
			flags:        flags,
			tableEvent:   tableRowDeleted,
			rowFolderID:  rowFID,
			rowMessageID: rowMID,
		})
	}
	return out
}

func appendRowUpsertEvents(out []notification, store *objectstore.Store, flags uint16, ts *tableState, newIDs []int64, upserts []rowUpsert) ([]notification, error) {
	for i := range upserts {
		u := upserts[i]
		props, err := ts.rowProps(store, u.idx)
		if err != nil {
			return nil, err
		}
		rp := ext.NewPush(ext.FlagUTF16)
		if err := buildPropertyRow(rp, ts.columns, props); err != nil {
			return nil, err
		}
		rowFID, rowMID := rowIDsForEntity(ts, u.id)
		var afterFID, afterMID uint64
		if u.idx > 0 {
			afterFID, afterMID = rowIDsForEntity(ts, newIDs[u.idx-1])
		}
		ev := tableRowAdded
		if u.kind == rowChangeMod {
			ev = tableRowModified
		}
		out = append(out, notification{
			flags:         flags,
			tableEvent:    ev,
			rowFolderID:   rowFID,
			rowMessageID:  rowMID,
			afterFolderID: afterFID,
			afterRowID:    afterMID,
			rowData:       rp.Bytes(),
		})
	}
	return out, nil
}
