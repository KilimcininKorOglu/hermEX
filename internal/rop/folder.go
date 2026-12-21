package rop

import (
	"encoding/binary"
	"errors"
	"slices"

	"hermex/internal/ext"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

// tableKind distinguishes the two table shapes a folder yields.
type tableKind uint8

const (
	tableContents   tableKind = iota // the folder's messages
	tableHierarchy                   // the folder's child folders
	tableAttachment                  // a message's attachments
	tablePermission                  // a folder's permission members
	tableRules                       // a folder's rules
)

// tableStatus values ([MS-OXCTABL] 2.2.2.1.3). v1 builds the table eagerly, so
// it is always complete.
const tableStatusComplete uint8 = 0x00

// tableState is the in-memory table a Get*Table ROP builds: a snapshot of the
// rows taken at creation plus the client's chosen column set and a forward
// cursor. The snapshot slices (messages/folders/attachments) are the immutable
// base; rows holds the visible row sequence (category headers + expanded leaves)
// once RopSortTable, RopRestrict, or MVI expansion has been applied (nil means
// identity store order).
type tableState struct {
	kind          tableKind
	folderID      int64        // tableContents / tableHierarchy: the folder the table was opened on
	softDeleted   bool         // tableContents: the table shows the folder's Recoverable Items side
	associated    bool         // tableContents: the table shows the folder's FAI (associated) items
	notify        bool         // emit a table notification when the folder moves; cleared by NoNotifications
	signal        *tableSignal // the folder's change baseline the next poll diffs against; nil until seeded
	columns       []mapi.PropTag
	messageIDs    []int64                  // tableContents base rows, addressed by store id
	folders       []objectstore.FolderInfo // tableHierarchy base rows
	attachments   []mapi.PropertyValues    // tableAttachment base rows (attachment property bags)
	permissions   []mapi.PropertyValues    // tablePermission base rows (member property bags)
	rules         []mapi.PropertyValues    // tableRules base rows (rule property bags)
	sortKeys      []sortKey                // RopSortTable order; empty = store order
	catCount      uint16                   // categorized SortOrder prefix length
	expandedCount uint16                   // initially expanded category depth count
	mviColTag     mapi.PropTag             // MviFlag column set via RopSetColumns
	catRoots      []*categoryNode          // top-level category headings when catCount > 0
	catByID       map[uint64]*categoryNode // category headings indexed by CategoryId
	restriction   *mapi.Restriction        // RopRestrict filter; nil = no filter
	rows          []visibleRow             // flattened visible view; nil = identity base order
	cursor        int
	bookmarks     map[uint16]tableBookmark // named cursor positions keyed by bookmark index
	nextBookmark  uint16
	rights        rightsResolver // tableHierarchy: the caller's rights, for PidTagRights and PidTagAccess
	publicReadSet map[int64]bool // tableContents on public store: per-user read MIDs
	memberOfDL    func(memberVal, dlVal any) bool
	logonID       uint8            // wire LogonId owning this table
	rowCN         map[int64]uint64 // last polled change numbers for row-level diffing
	viewIDs       []int64          // previous visible row entity IDs (MID or FID) for row-level diffing
}

// baseCount reports the immutable base row count for the table kind.
func (t *tableState) baseCount() int {
	switch t.kind {
	case tableHierarchy:
		return len(t.folders)
	case tableAttachment:
		return len(t.attachments)
	case tablePermission:
		return len(t.permissions)
	case tableRules:
		return len(t.rules)
	default:
		return len(t.messageIDs)
	}
}

// total reports the number of visible rows QueryRows can page: the active view
// length once sorted/restricted/categorized, else the full base.
func (t *tableState) total() int {
	if t.rows != nil {
		return len(t.rows)
	}
	return t.baseCount()
}

// baseIndex maps a view position to its immutable base-row index.
func (t *tableState) baseIndex(idx int) int {
	if t.rows != nil {
		return t.rows[idx].base
	}
	return idx
}

// rowProps projects the column set for the visible row at idx: category headings
// synthesize table grouping metadata; leaf rows project from the store or snapshot.
func (t *tableState) rowProps(store *objectstore.Store, idx int) (mapi.PropertyValues, error) {
	var vr visibleRow
	if t.rows != nil {
		vr = t.rows[idx]
		if vr.cat != nil {
			return t.categoryRow(vr.cat), nil
		}
	} else {
		vr = visibleRow{base: idx}
	}
	base := vr.base
	switch t.kind {
	case tableHierarchy:
		return t.folderRow(store, base)
	case tablePermission:
		return t.permissions[base], nil
	case tableRules:
		return t.rules[base], nil
	case tableAttachment:
		return t.attachmentRow(base), nil
	}
	return t.messageLeafRow(store, vr, t.columns)
}

// folderRow projects one hierarchy row, synthesizing the folder's EID when the
// column set asks for it.
func (t *tableState) folderRow(store *objectstore.Store, base int) (mapi.PropertyValues, error) {
	return folderProps(store, t.folders[base].ID, t.columns, t.rights)
}

// requestsAny reports whether a read asks for any of the given tags; an empty
// request asks for everything.
func requestsAny(tags, of []mapi.PropTag) bool {
	return len(tags) == 0 || slices.ContainsFunc(of, func(t mapi.PropTag) bool { return slices.Contains(tags, t) })
}

// computedFolderTags are the folder properties the store computes; a read that
// asks for none of them skips the computation.
var computedFolderTags = []mapi.PropTag{
	mapi.PrContentCount, mapi.PrContentUnreadCount, mapi.PrMessageSizeExtended,
	mapi.PrMessageSize, mapi.PrSubfolders, mapi.PrFolderType, mapi.PrFolderFlags, mapi.PrFolderID,
	mapi.PrLocalCommitTime, mapi.PrLocalCommitTimeMax, mapi.PrHierRev,
}

// folderProps returns a folder's stored properties overlaid with the ones the
// store computes ([MS-OXCFOLD] 2.2.2.2.1), narrowed to tags, or all of them when
// tags is empty. A computed value replaces a stored one: a counter seeded at
// creation says nothing about the folder now.
func folderProps(store *objectstore.Store, fid int64, tags []mapi.PropTag, rights rightsResolver) (mapi.PropertyValues, error) {
	props, err := store.GetFolderProperties(fid, tags...)
	if err != nil {
		return nil, err
	}
	if requestsAny(tags, folderIdentityTags) {
		if err := addFolderIdentity(&props, store, fid, tags, rights); err != nil {
			return nil, err
		}
	}
	if !requestsAny(tags, computedFolderTags) {
		return props, nil
	}
	computed, err := store.FolderComputedProps(fid)
	if err != nil {
		return nil, err
	}
	for _, tv := range computed {
		if len(tags) == 0 || slices.Contains(tags, tv.Tag) {
			props.Set(tv.Tag, tv.Value)
		}
	}
	return props, nil
}

// messageProps returns a stored message's properties overlaid with the ones the
// store computes ([MS-OXCMSG] 2.2.1.6, 2.2.1.9, 2.2.1.10), narrowed to tags, or all
// of them when tags is empty. A computed value replaces a stored one: the read
// state and the paperclip change without a property write.
func messageProps(store *objectstore.Store, mid int64, tags []mapi.PropTag) (mapi.PropertyValues, error) {
	props, err := store.GetMessageProperties(mid, tags...)
	if err != nil {
		return nil, err
	}
	computed, err := store.MessageComputedProps(mid, tags...)
	if err != nil {
		return nil, err
	}
	for _, tv := range computed {
		props.Set(tv.Tag, tv.Value)
	}
	return props, nil
}

// attachmentRow projects one attachment row. The bags are already in memory, so
// it copies before synthesizing the computed columns and the stored snapshot is
// not mutated. A stored attach number is authoritative; only when one is absent
// (legacy data predating stored numbers) is the base row index used instead.
func (t *tableState) attachmentRow(base int) mapi.PropertyValues {
	row := append(mapi.PropertyValues(nil), t.attachments[base]...)
	if slices.Contains(t.columns, mapi.PrAttachNum) {
		if _, ok := row.Get(mapi.PrAttachNum); !ok {
			// #nosec G115 -- an index into the message's in-memory attachment list
			row.Set(mapi.PrAttachNum, int32(base))
		}
	}
	if slices.Contains(t.columns, mapi.PrRecordKey) {
		row.Set(mapi.PrRecordKey, attachmentRecordKey(base))
	}
	if slices.Contains(t.columns, mapi.PrMid) {
		row.Set(mapi.PrMid, attachmentRowMid(base))
	}
	return row
}

// attachmentKeyLead marks a key derived from an attachment's position in its
// message.
const attachmentKeyLead = 0xA2

// attachmentRecordKey computes an attachment's PidTagRecordKey: the lead byte
// then the attachment's position among its message's attachments as a big-endian
// 64-bit value. The key is scoped to the message and does not encode the message
// id, so it stays the same when the message moves, which re-files it under a new
// id. The position is the attachment's rank in storage order, which a move keeps.
func attachmentRecordKey(pos int) []byte {
	key := make([]byte, 9)
	key[0] = attachmentKeyLead
	// #nosec G115 -- an index into the message's attachment list, never negative
	binary.BigEndian.PutUint64(key[1:], uint64(pos))
	return key
}

// attachmentRowMid computes the PidTagMid column of an attachment table row. A
// MAPI client builds each row's PidTagInstanceKey from the table's first column,
// and it puts PidTagMid first, so the parent message's id would give every row
// the same instance key. The value is therefore distinct per row instead.
func attachmentRowMid(pos int) int64 {
	// #nosec G115 -- the lead byte and a non-negative list index fill the 64 bits; the signed view holds the same bits
	return int64(uint64(attachmentKeyLead)<<56 | uint64(pos))
}

// ropOpenFolder handles RopOpenFolder ([MS-OXCFOLD] 2.2.1.1): it resolves the
// folder entry id against the store, registers a folder object at the output
// handle, and returns the (rules, ghost) flags. The 64-bit FolderId is an EID
// whose global-counter value is the objectstore folder id.
func (s *Session) ropOpenFolder(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	ohindex, e1 := p.Uint8()    // OutputHandleIndex
	folderEID, e2 := p.Uint64() // FolderId
	e3 := p.Skip(1)             // OpenModeFlags
	if e1 != nil || e2 != nil || e3 != nil {
		return false
	}
	parent := s.get(handleAt(handles, hindex))
	if parent == nil || parent.store == nil {
		writeErr(out, ropOpenFolder, ohindex, ecError)
		return true
	}
	// #nosec G115 -- a store id crosses SQLite's signed 64-bit column; both widths hold the same bits and the value round-trips exactly
	fid := int64(mapi.EID(folderEID).GCValue())
	exists, err := parent.store.FolderExists(fid)
	if err != nil {
		s.writeStoreErr(out, ropOpenFolder, ohindex, err)
		return true
	}
	if !exists {
		writeErr(out, ropOpenFolder, ohindex, ecNotFound)
		return true
	}
	// A delegate may open only a folder visible to them; an owner is unrestricted.
	if ok, err := s.authorize(parent.store, fid, mapi.FrightsVisible); err != nil {
		writeErr(out, ropOpenFolder, ohindex, ecError)
		return true
	} else if !ok {
		s.logAuthzDeny(ropOpenFolder, parent.store, fid, mapi.FrightsVisible)
		writeErr(out, ropOpenFolder, ohindex, ecAccessDenied)
		return true
	}
	h := s.alloc(&object{kind: kindFolder, store: parent.store, folderID: fid, rights: s.rightsFor(parent.store)})
	setHandle(handles, ohindex, h)

	out.Uint8(ropOpenFolder)
	out.Uint8(ohindex)
	out.Uint32(ecSuccess)
	out.Uint8(0) // HasRules
	out.Uint8(0) // HasGhostedRows (this is a private, non-ghosted folder)
	return true
}

// tableFlagAssociated is the RopGetContentsTable TableFlags bit ([MS-OXCFOLD]
// 2.2.1.14.1) that requests the folder's associated (FAI) items.
const tableFlagAssociated uint8 = 0x02

// tableFlagSoftDeletes is the RopGetContentsTable TableFlags bit ([MS-OXCFOLD]
// 2.2.1.14.1) that asks for the Recoverable Items dumpster (soft-deleted items)
// instead of live mail. The server ANDs the raw wire byte with it directly.
const tableFlagSoftDeletes uint8 = 0x20

// tableFlagNoNotifications is the TableFlags bit ([MS-OXCFOLD] 2.2.1.13.1 and
// 2.2.1.14.1) a client sets to say it does not want table notifications for the
// table it is opening. Both Get*Table ROPs carry it in the same position, so one
// constant serves both.
const tableFlagNoNotifications uint8 = 0x10

// contentsTableIDs lists the messages a contents table of folder shows: the
// associated (FAI) items when requested, the soft-deleted ones when asked for,
// the messages a search folder finds, and the folder's own messages otherwise.
func (s *Session) contentsTableIDs(folder *object, softDeleted, associated bool) ([]int64, error) {
	if associated {
		if softDeleted {
			return folder.store.ListSoftDeletedAssociatedIDs(folder.folderID)
		}
		return folder.store.ListAssociatedIDs(folder.folderID)
	}
	if softDeleted {
		return folder.store.ListSoftDeletedIDs(folder.folderID)
	}
	isSearch, err := folder.store.IsSearchFolder(folder.folderID)
	if err != nil && !errors.Is(err, objectstore.ErrNotFound) {
		return nil, err
	}
	if isSearch {
		ids, err := folder.store.SearchFolderMessageIDs(folder.folderID)
		if err != nil {
			return nil, err
		}
		ids, err = s.readableResults(folder.store, ids)
		if err != nil {
			return nil, err
		}
		return s.filterDelegatePrivateIDs(folder.store, ids)
	}
	ids, err := folder.store.ListMessageIDs(folder.folderID)
	if err != nil {
		return nil, err
	}
	return s.filterDelegatePrivateIDs(folder.store, ids)
}

func (s *Session) filterDelegatePrivateIDs(store *objectstore.Store, ids []int64) ([]int64, error) {
	caller, delegate := s.delegateCallers[store]
	if !delegate || len(ids) == 0 {
		return ids, nil
	}
	allowPriv, err := store.DelegateCanViewPrivate(caller)
	if err != nil || allowPriv {
		return ids, err
	}
	out := make([]int64, 0, len(ids))
	for i := range ids {
		priv, pErr := ropIsPrivateMessage(store, ids[i])
		if pErr == nil && priv {
			continue
		}
		out = append(out, ids[i])
	}
	return out, nil
}

// readableResults keeps the search results a delegate may read: a search folder
// gathers messages from its scope folders, their subfolders when recursive, so
// each result needs ReadAny on the folder it lives in. An owner keeps them all.
func (s *Session) readableResults(store *objectstore.Store, ids []int64) ([]int64, error) {
	if _, delegate := s.delegateCallers[store]; !delegate {
		return ids, nil
	}
	allowed := map[int64]bool{}
	out := ids[:0:0]
	for _, id := range ids {
		fid, err := store.MessageFolder(id)
		if err != nil {
			return nil, err
		}
		ok, seen := allowed[fid]
		if !seen {
			if ok, err = s.authorize(store, fid, mapi.FrightsReadAny); err != nil {
				return nil, err
			}
			allowed[fid] = ok
		}
		if ok {
			out = append(out, id)
		}
	}
	return out, nil
}

// ropGetContentsTable handles RopGetContentsTable ([MS-OXCFOLD] 2.2.1.14): it
// snapshots the folder's messages into a new table object and returns the row
// count. With the SHOW_SOFT_DELETES TableFlags bit set it snapshots the folder's
// soft-deleted (Recoverable Items) messages instead. The columns are chosen later
// via RopSetColumns; rows are read by RopQueryRows.
func (s *Session) ropGetContentsTable(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	ohindex, e1 := p.Uint8()    // OutputHandleIndex
	tableFlags, e2 := p.Uint8() // TableFlags
	if e1 != nil || e2 != nil {
		return false
	}
	folder, ok := s.openFolder(out, ropGetContentsTable, handles, hindex, ohindex)
	if !ok {
		return true
	}
	// Opening the folder required only Visible; reading its items requires ReadAny.
	if ok, err := s.authorize(folder.store, folder.folderID, mapi.FrightsReadAny); err != nil {
		writeErr(out, ropGetContentsTable, ohindex, ecError)
		return true
	} else if !ok {
		s.logAuthzDeny(ropGetContentsTable, folder.store, folder.folderID, mapi.FrightsReadAny)
		writeErr(out, ropGetContentsTable, ohindex, ecAccessDenied)
		return true
	}
	// Only the ids are snapshotted: a row's values are read from the store when
	// RopQueryRows serves it, so the index row's subject, sender and preview would
	// be built for every message in the folder and never read.
	softDeleted := tableFlags&tableFlagSoftDeletes != 0
	associated := tableFlags&tableFlagAssociated != 0
	ids, err := s.contentsTableIDs(folder, softDeleted, associated)
	if err != nil {
		s.writeStoreErr(out, ropGetContentsTable, ohindex, err)
		return true
	}
	t := &tableState{
		kind:          tableContents,
		folderID:      folder.folderID,
		softDeleted:   softDeleted,
		associated:    associated,
		notify:        tableFlags&tableFlagNoNotifications == 0,
		messageIDs:    ids,
		publicReadSet: s.publicReadFlagSet(folder.store),
		memberOfDL:    s.memberOfDLFunc(),
		logonID:       s.logonID,
	}
	h := s.alloc(&object{kind: kindTable, store: folder.store, table: t})
	setHandle(handles, ohindex, h)

	out.Uint8(ropGetContentsTable)
	out.Uint8(ohindex)
	out.Uint32(ecSuccess)
	// #nosec G115 -- a Go slice length; the buffer it measures is orders of magnitude below the field
	out.Uint32(uint32(len(ids))) // RowCount
	return true
}

// ropSetColumns handles RopSetColumns ([MS-OXCTABL] 2.2.2.2): it validates flags
// and property tags, records MVI expansion columns, and updates the column set.
func (s *Session) ropSetColumns(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	flags, e1 := p.Uint8() // SetColumnsFlags
	cols, e2 := p.PropTags()
	if e1 != nil || e2 != nil {
		return false
	}
	table, ok := s.openTable(out, ropSetColumns, handles, hindex, ecNotSupported)
	if !ok {
		return true
	}
	mviCol, errCode := validateSetColumns(flags, cols)
	if errCode != ecSuccess {
		table.table.columns = nil
		writeErr(out, ropSetColumns, hindex, errCode)
		return true
	}
	ts := table.table
	mviChanged := mviCol != ts.mviColTag
	ts.columns = cols
	ts.mviColTag = mviCol
	if mviChanged && ts.kind == tableContents && table.store != nil {
		if err := ts.rebuildView(table.store); err != nil {
			writeErr(out, ropSetColumns, hindex, ecError)
			return true
		}
	}
	out.Uint8(ropSetColumns)
	out.Uint8(hindex)
	out.Uint32(ecSuccess)
	out.Uint8(tableStatusComplete) // TableStatus
	return true
}
