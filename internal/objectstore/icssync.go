package objectstore

import (
	"database/sql"
	"slices"

	"hermex/internal/ics"
	"hermex/internal/mapi"
)

// homeReplID is the private store's replica id for EID encoding. Replica id 1 is
// reserved (the replguidmap allocator hands out 6 and up), and the rop layer
// already wraps every folder/message id as MakeEIDEx(1, …) on the wire. The ics
// replica mapper therefore maps the store's own replica GUID to this id, so a
// client idset converted through it is keyed by 1, the same space the diff
// below builds its lookup EIDs in.
const homeReplID uint16 = 1

// IDRange is an inclusive range of home-replica GC values. Deletions are kept as
// ranges because a client's given set can name billions of ids in one GLOBSET
// Range command; the diff's cost follows the ids the store holds instead.
type IDRange struct{ Lo, Hi uint64 }

// ContentSyncRequest configures a contents (message) synchronization diff over
// one folder ([MS-OXCFXICS] 3.3.5.13 GetContentsSync). Given holds the MIDs the
// client already has; Seen, SeenFAI, and Read hold the change numbers it has
// acknowledged for normal messages, FAI (folder-associated) messages, and read
// state.
//
// Each of Seen, SeenFAI, and Read must be non-nil IFF its SYNC class is enabled
// (SYNC_NORMAL / SYNC_ASSOCIATED / SYNC_READ_STATE); a nil set disables that
// class, normal or FAI messages of a disabled class are skipped entirely, and a
// nil Read suppresses read-state reporting. Given may be empty (an initial sync)
// but should be non-nil. Every idset must be in a loose, queryable form (post
// Convert) keyed by the home replica id.
type ContentSyncRequest struct {
	FolderID      int64
	Given         *ics.IDSet
	Seen          *ics.IDSet
	SeenFAI       *ics.IDSet
	Read          *ics.IDSet
	Restriction   *mapi.Restriction
	MessageFilter func(mid int64) bool
}

// ContentSyncResult is the computed contents delta. Every id is a bare
// home-replica GC value: a MID (message_id) in the *MIDs fields, a change number
// in LastCN / LastReadCN. The download path wraps each with mapi.MakeEIDEx(1, …)
// for the wire markers and re-reads the changed messages' full content.
type ContentSyncResult struct {
	ChangedMIDs  []uint64  // messages to (re)download: new or content-changed
	UpdatedMIDs  []uint64  // the subset of ChangedMIDs the client already had (a modification, not a create)
	GivenMIDs    []uint64  // the store's current in-scope MIDs, the client's new given set
	DeletedMIDs  []IDRange // given MIDs that no longer exist at all, as ranges
	NoLongerMIDs []uint64  // given MIDs still stored but outside this sync's scope (e.g. FAI when only SYNC_NORMAL)
	ReadMIDs     []uint64  // body-up-to-date MIDs whose read state changed to read
	UnreadMIDs   []uint64  // body-up-to-date MIDs whose read state changed to unread
	LastCN       uint64    // the highest change number scanned (the client's new Seen high-water mark)
	LastReadCN   uint64    // the highest read change number scanned (the client's new Read high-water mark)

	// The count and total size of the associated and normal messages in
	// ChangedMIDs, the totals a progress-mode download announces.
	FAICount    uint32
	FAISize     uint64
	NormalCount uint32
	NormalSize  uint64
}

// GetContentSync computes the message delta for one folder against the client's
// prior synchronization state. It scans every live message, classifies each as
// up to date, content-changed, or read-state-changed against the client's given/
// seen/read idsets, then enumerates the given set to find deletions.
//
// Both classification branches are live end to end. The "updated" (content-
// changed) branch fires because ModifyMessageProperties bumps change_number on an
// in-place edit; the read-state branch fires because a read-flag flip allocates a
// read_cn, the authoritative path in read.go, and the ImportReadStateChanges
// upload path. A client that has not seen the new change_number / read_cn is sent
// the message again. v1 reads only live (is_deleted=0) rows, so a soft-deleted
// given MID is reported as deleted rather than no-longer; the changed set is
// emitted in MID order, not delivery-time order. The given set is assumed to be
// a well-formed idset sized to a real mailbox.
func (s *Store) GetContentSync(req ContentSyncRequest) (ContentSyncResult, error) {
	var res ContentSyncResult
	if err := s.requireLiveFolder(req.FolderID); err != nil {
		return res, err
	}
	rows, err := s.objdb.Query(
		`SELECT message_id, change_number, is_associated, read_state, read_cn, message_size
		   FROM messages WHERE parent_fid=? AND is_deleted=0`, req.FolderID)
	if err != nil {
		return res, err
	}
	defer closeRows(rows, &err)

	scan := contentScan{
		store:     s,
		counts:    NewCountState(),
		allMIDs:   make(map[uint64]struct{}),
		existence: make(map[uint64]struct{}),
	}
	for rows.Next() {
		row, err := scanContentRow(rows)
		if err != nil {
			return res, err
		}
		scan.classify(row, req, &res)
	}
	if err := rows.Err(); err != nil {
		return res, err
	}

	for mid := range scan.existence {
		res.GivenMIDs = append(res.GivenMIDs, mid)
	}
	scan.appendDeletions(req.Given, &res)
	for _, rc := range scan.readChanges {
		if rc.read {
			res.ReadMIDs = append(res.ReadMIDs, rc.mid)
		} else {
			res.UnreadMIDs = append(res.UnreadMIDs, rc.mid)
		}
	}

	for _, set := range [][]uint64{
		res.ChangedMIDs, res.UpdatedMIDs, res.GivenMIDs,
		res.NoLongerMIDs, res.ReadMIDs, res.UnreadMIDs,
	} {
		slices.Sort(set)
	}
	sortRanges(res.DeletedMIDs)
	return res, nil
}

// contentRow is one message row the content-sync scan reads.
type contentRow struct {
	mid       uint64
	cn        uint64
	isFAI     bool
	readState bool
	readCN    uint64 // 0 when the message never had its read state flipped
	size      uint64
}

func scanContentRow(rows *sql.Rows) (contentRow, error) {
	var (
		mid, cn   int64
		assoc     sql.NullInt64
		readState int
		readCN    sql.NullInt64
		size      sql.NullInt64
	)
	if err := rows.Scan(&mid, &cn, &assoc, &readState, &readCN, &size); err != nil {
		return contentRow{}, err
	}
	row := contentRow{
		// #nosec G115 -- a store id crosses SQLite's signed 64-bit column; both widths hold the same bits and the value round-trips exactly
		mid: uint64(mid),
		// #nosec G115 -- a store id crosses SQLite's signed 64-bit column; both widths hold the same bits and the value round-trips exactly
		cn:        uint64(cn),
		isFAI:     assoc.Valid && assoc.Int64 != 0,
		readState: readState != 0,
		// #nosec G115 -- a size crosses SQLite's signed 64-bit column and is never negative
		size: uint64(max(size.Int64, 0)),
	}
	if readCN.Valid {
		// #nosec G115 -- a store id crosses SQLite's signed 64-bit column; both widths hold the same bits and the value round-trips exactly
		row.readCN = uint64(readCN.Int64)
	}
	return row, nil
}

// contentScan accumulates what one pass over the folder's live messages needs to
// remember: every message id seen, the subset in scope for the client's request,
// and the read-state-only changes found along the way.
type contentScan struct {
	store       *Store
	counts      *CountState
	allMIDs     map[uint64]struct{}
	existence   map[uint64]struct{}
	readChanges []readChange
}

// readChange is a message whose read state moved without its body changing.
type readChange struct {
	mid  uint64
	read bool
}

// classify places one row into the result: up to date, content-changed, or
// read-state-changed. A row whose class the request did not ask for is recorded
// as existing but left out of scope, so the deletion pass can tell "no longer in
// scope" from "gone".
func (sc *contentScan) classify(row contentRow, req ContentSyncRequest, res *ContentSyncResult) {
	sc.allMIDs[row.mid] = struct{}{}
	seen := req.Seen
	if row.isFAI {
		seen = req.SeenFAI
	}
	if seen == nil || !sc.inSyncScope(row, req) {
		return // this class or item is out of scope for the request
	}
	sc.existence[row.mid] = struct{}{}
	res.LastCN = max(res.LastCN, row.cn)
	res.LastReadCN = max(res.LastReadCN, row.readCN)

	inGiven := req.Given != nil && req.Given.Contains(mapi.MakeEIDEx(homeReplID, row.mid))
	if inGiven && seen.Contains(mapi.MakeEIDEx(homeReplID, row.cn)) {
		// Body up to date. For a normal message, a read_cn the client has not
		// acknowledged is a read-state-only change.
		if sc.readStateChanged(row, req.Read) {
			sc.readChanges = append(sc.readChanges, readChange{row.mid, row.readState})
		}
		return
	}
	res.ChangedMIDs = append(res.ChangedMIDs, row.mid)
	if inGiven {
		res.UpdatedMIDs = append(res.UpdatedMIDs, row.mid)
	}
	res.countChange(row)
}

func (sc *contentScan) inSyncScope(row contentRow, req ContentSyncRequest) bool {
	if row.isFAI {
		return true
	}
	// #nosec G115 -- a store id crosses SQLite's signed 64-bit column; both widths hold the same bits
	mid := int64(row.mid)
	if req.MessageFilter != nil && !req.MessageFilter(mid) {
		return false
	}
	if req.Restriction == nil || sc.store == nil {
		return true
	}
	return sc.store.messageMatchesSyncRestriction(mid, row.size, *req.Restriction, sc.counts)
}

func (s *Store) messageMatchesSyncRestriction(mid int64, size uint64, r mapi.Restriction, counts *CountState) bool {
	props, err := s.GetMessageProperties(mid)
	if err != nil {
		return false
	}
	// #nosec G115 -- bounded by maxInt64 in clampLong
	props.Set(mapi.PrMessageSize, clampLong(int64(size)))
	computed, err := s.MessageComputedProps(mid)
	if err == nil {
		for i := range computed {
			props.Set(computed[i].Tag, computed[i].Value)
		}
	}
	return EvalRestrictionWith(r, props, s.MessageEvalContext(mid, counts, nil))
}

// countChange adds one changed message to the progress totals of its class.
func (res *ContentSyncResult) countChange(row contentRow) {
	if row.isFAI {
		res.FAICount++
		res.FAISize += row.size
		return
	}
	res.NormalCount++
	res.NormalSize += row.size
}

// readStateChanged reports whether a body-current message carries a read_cn the
// client has not acknowledged. An FAI message has no read state.
func (sc *contentScan) readStateChanged(row contentRow, ack *ics.IDSet) bool {
	if row.isFAI || ack == nil || row.readCN == 0 {
		return false
	}
	return !ack.Contains(mapi.MakeEIDEx(homeReplID, row.readCN))
}

// appendDeletions walks the client's given set for ids this store no longer
// serves. A foreign-replica id (replid > 1) is unconditionally gone from this
// store; a home id absent from the in-scope set is either still stored but out
// of scope (no-longer) or truly gone.
//
// It visits only the stored ids inside each given range, so its cost follows the
// folder's size, not the width of a range the client chose.
func (sc *contentScan) appendDeletions(given *ics.IDSet, res *ContentSyncResult) {
	if given == nil {
		return
	}
	stored := sortedKeys(sc.allMIDs)
	given.ForEachRange(func(replid uint16, lo, hi uint64) {
		if replid != homeReplID {
			if replid > homeReplID {
				res.DeletedMIDs = append(res.DeletedMIDs, IDRange{lo, hi})
			}
			return
		}
		res.DeletedMIDs = appendGaps(res.DeletedMIDs, lo, hi, stored, func(v uint64) {
			if _, ok := sc.existence[v]; !ok {
				res.NoLongerMIDs = append(res.NoLongerMIDs, v)
			}
		})
	})
}

// appendGaps appends to out the parts of [lo,hi] that hold no id of stored
// (sorted), and calls each for every stored id inside [lo,hi].
func appendGaps(out []IDRange, lo, hi uint64, stored []uint64, each func(uint64)) []IDRange {
	next := lo
	i, _ := slices.BinarySearch(stored, lo)
	for ; i < len(stored) && stored[i] <= hi; i++ {
		v := stored[i]
		if v > next {
			out = append(out, IDRange{next, v - 1})
		}
		each(v)
		next = v + 1
	}
	if next <= hi && next != 0 {
		out = append(out, IDRange{next, hi})
	}
	return out
}

// sortedKeys returns a set's members in ascending order.
func sortedKeys(set map[uint64]struct{}) []uint64 {
	out := make([]uint64, 0, len(set))
	for v := range set {
		out = append(out, v)
	}
	slices.Sort(out)
	return out
}

// sortRanges orders ranges by their low bound.
func sortRanges(rs []IDRange) {
	slices.SortFunc(rs, func(a, b IDRange) int {
		switch {
		case a.Lo < b.Lo:
			return -1
		case a.Lo > b.Lo:
			return 1
		}
		return 0
	})
}

// HierarchySyncRequest configures a folder-hierarchy synchronization diff
// ([MS-OXCFXICS] 3.3.5.12 GetHierarchySync) over the subtree below FolderID.
// Given holds the FIDs the client already has; Seen holds the change numbers it
// has acknowledged. Both idsets must be loose and keyed by the home replica id.
type HierarchySyncRequest struct {
	FolderID int64
	Given    *ics.IDSet
	Seen     *ics.IDSet
}

// HierarchySyncResult is the computed hierarchy delta, with ids as bare
// home-replica GC values (folder_id in the *FIDs fields, a change number in
// LastCN). A hierarchy has no FAI, read state, or restriction, so there is no
// no-longer set: a given FID absent from the live subtree is reported deleted.
type HierarchySyncResult struct {
	ChangedFIDs []uint64  // subfolders to (re)download
	GivenFIDs   []uint64  // the store's current subtree FIDs, the client's new given set
	DeletedFIDs []IDRange // given FIDs no longer in the live subtree, as ranges
	LastCN      uint64    // the highest change number scanned (the client's new Seen high-water mark)
}

// GetHierarchySync computes the subfolder delta for a folder subtree against the
// client's prior state. It walks every live descendant of FolderID, marks each
// changed unless the client both has the FID and has seen its change number, then
// enumerates the given set to find deletions. Like GetContentSync it reads only
// live (is_deleted=0) folders, so a soft-deleted given FID is reported deleted.
func (s *Store) GetHierarchySync(req HierarchySyncRequest) (HierarchySyncResult, error) {
	var res HierarchySyncResult
	if err := s.requireLiveFolder(req.FolderID); err != nil {
		return res, err
	}
	rows, err := s.objdb.Query(
		`WITH RECURSIVE subtree(folder_id, change_number) AS (
			SELECT folder_id, change_number FROM folders WHERE parent_id=? AND is_deleted=0
			UNION ALL
			SELECT f.folder_id, f.change_number FROM folders f
			  JOIN subtree s ON f.parent_id = s.folder_id
			 WHERE f.is_deleted=0)
		 SELECT folder_id, change_number FROM subtree`, req.FolderID)
	if err != nil {
		return res, err
	}
	defer closeRows(rows, &err)

	existence := make(map[uint64]struct{})
	for rows.Next() {
		var fid, cn int64
		if err := rows.Scan(&fid, &cn); err != nil {
			return res, err
		}
		// #nosec G115 -- a store id crosses SQLite's signed 64-bit column; both widths hold the same bits and the value round-trips exactly
		ufid, ucn := uint64(fid), uint64(cn)
		existence[ufid] = struct{}{}
		res.LastCN = max(res.LastCN, ucn)
		if !folderUpToDate(req, ufid, ucn) {
			res.ChangedFIDs = append(res.ChangedFIDs, ufid)
		}
	}
	if err := rows.Err(); err != nil {
		return res, err
	}

	for fid := range existence {
		res.GivenFIDs = append(res.GivenFIDs, fid)
	}
	appendDeletedFolders(req.Given, existence, &res)

	slices.Sort(res.ChangedFIDs)
	slices.Sort(res.GivenFIDs)
	sortRanges(res.DeletedFIDs)
	return res, nil
}

// folderUpToDate reports whether the client already holds this folder at this
// change number, so it needs no update.
func folderUpToDate(req HierarchySyncRequest, fid, cn uint64) bool {
	if req.Given == nil || !req.Given.Contains(mapi.MakeEIDEx(homeReplID, fid)) {
		return false
	}
	return req.Seen != nil && req.Seen.Contains(mapi.MakeEIDEx(homeReplID, cn))
}

// appendDeletedFolders walks the client's given set for folders the live subtree
// no longer holds. A hierarchy has no out-of-scope class, so every missing id is
// a deletion.
func appendDeletedFolders(given *ics.IDSet, existence map[uint64]struct{}, res *HierarchySyncResult) {
	if given == nil {
		return
	}
	stored := sortedKeys(existence)
	given.ForEachRange(func(replid uint16, lo, hi uint64) {
		if replid != homeReplID && replid <= homeReplID {
			return
		}
		res.DeletedFIDs = appendGaps(res.DeletedFIDs, lo, hi, stored, func(uint64) {})
	})
}
