package objectstore

import (
	"database/sql"
	"errors"
	"slices"
	"time"

	"hermex/internal/mapi"
)

// FolderInfo is the per-folder metadata needed to enumerate a mailbox's folder
// tree (e.g. for IMAP LIST). ParentID is nil for a top-level folder, one
// directly under the IPM subtree, which clients see as a mailbox root.
type FolderInfo struct {
	ID          int64
	ParentID    *int64
	DisplayName string
	Subscribed  bool
}

// folderNode is an (id, parent) pair from a hierarchy walk.
type folderNode struct {
	id     int64
	parent int64
}

// CreateFolder creates a folder under parent and returns its id. A nil parent
// places it at the top level, directly under the IPM subtree, which is where
// clients create their own folders. The folder is provisioned like a built-in
// one: a freshly allocated id, a message-id range, a change number, and the
// standard property bag (display name, note container class, timestamps,
// change key). A live sibling already holding displayName refuses the create
// with ErrFolderExists ([MS-OXCFOLD] 3.2.5.2: sibling folders cannot have the
// same name); the check runs inside the insert's transaction, so two concurrent
// creates cannot both pass it. Built-in folders are addressed by their fixed ids
// and never created here.
func (s *Store) CreateFolder(parent *int64, displayName string) (_ int64, err error) {
	replica, err := s.replicaGUID()
	if err != nil {
		return 0, err
	}
	parentFID := s.ipmSubtree()
	if parent != nil {
		parentFID = *parent
	}
	tx, err := s.objdb.Begin()
	if err != nil {
		return 0, err
	}
	defer rollbackTx(tx, &err)

	if err := siblingNameFree(tx, parentFID, 0, displayName); err != nil {
		return 0, err
	}
	fid, cn, err := insertFolderRow(tx, parentFID)
	if err != nil {
		return 0, err
	}
	props, err := folderPropertyBag(tx, replica, mapi.UnixToNTTime(time.Now()), cn,
		displayName, mapi.ContainerClassNote, true, false)
	if err != nil {
		return 0, err
	}
	// #nosec G115 -- a store id crosses SQLite's signed 64-bit column; both widths hold the same bits and the value round-trips exactly
	if err := insertProps(tx, "folder_properties", "folder_id", int64(fid), props); err != nil {
		return 0, err
	}
	// #nosec G115 -- a store id crosses SQLite's signed 64-bit column cleanly
	if err := insertEWSEventTx(tx, EWSEvent{EventType: EWSEventCreated, FolderID: int64(fid), OldFolderID: parentFID, IsFolder: true}); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	s.publishChange("folder", cn, "")
	// #nosec G115 -- a store id crosses SQLite's signed 64-bit column; both widths hold the same bits and the value round-trips exactly
	return int64(fid), nil
}

// insertFolderRow allocates a new folder's id, its reserved message-id range and
// its change number, and writes the row. The range is carved at creation so
// every message the folder later holds draws its id from the folder's own block.
func insertFolderRow(tx *sql.Tx, parentFID int64) (fid, cn uint64, err error) {
	fid, err = allocateEID(tx)
	if err != nil {
		return 0, 0, err
	}
	begin, end, err := allocateRange(tx)
	if err != nil {
		return 0, 0, err
	}
	cn, err = allocateCN(tx)
	if err != nil {
		return 0, 0, err
	}
	if _, err := tx.Exec(
		`INSERT INTO folders (folder_id, parent_id, change_number, cur_eid, max_eid) VALUES (?, ?, ?, ?, ?)`,
		// #nosec G115 -- a store id crosses SQLite's signed 64-bit column; both widths hold the same bits and the value round-trips exactly
		int64(fid), parentFID, int64(cn), int64(begin), int64(end)); err != nil {
		return 0, 0, err
	}
	return fid, cn, countSubfolderChange(tx, parentFID)
}

// siblingNameFree reports ErrFolderExists when a live child of parentFID other
// than self already has name as its display name, read inside tx. self is 0 for
// a folder not created yet.
func siblingNameFree(tx *sql.Tx, parentFID, self int64, name string) error {
	enc, err := encodeValue(mapi.PrDisplayName.Type(), name)
	if err != nil {
		return err
	}
	var one int
	err = tx.QueryRow(
		`SELECT 1 FROM folders f JOIN folder_properties p ON p.folder_id = f.folder_id
		 WHERE f.parent_id=? AND f.folder_id<>? AND f.is_deleted=0 AND p.proptag=? AND p.propval=? LIMIT 1`,
		parentFID, self, int64(uint32(mapi.PrDisplayName)), enc).Scan(&one)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil
	case err != nil:
		return err
	}
	return ErrFolderExists
}

// FolderByName looks up a folder by parent and display name, reporting
// ok=false when none matches. A nil parent searches the top level (the IPM
// subtree's direct children). The name is matched against PR_DISPLAY_NAME.
func (s *Store) FolderByName(parent *int64, name string) (id int64, ok bool, err error) {
	parentFID := s.ipmSubtree()
	if parent != nil {
		parentFID = *parent
	}
	rows, err := s.objdb.Query(
		`SELECT folder_id FROM folders WHERE parent_id=? AND is_deleted=0`, parentFID)
	if err != nil {
		return 0, false, err
	}
	defer closeRows(rows, &err)
	var ids []int64
	for rows.Next() {
		var fid int64
		if err := rows.Scan(&fid); err != nil {
			return 0, false, err
		}
		ids = append(ids, fid)
	}
	if err := rows.Err(); err != nil {
		return 0, false, err
	}
	for _, fid := range ids {
		dn, err := s.folderDisplayName(fid)
		if err != nil {
			return 0, false, err
		}
		if dn == name {
			return fid, true, nil
		}
	}
	return 0, false, nil
}

// ListFolders returns the client-visible folder tree: every non-hidden,
// non-search folder in the IPM subtree, ordered by id. The subtree's direct
// children are reported with a nil ParentID (clients treat them as roots);
// deeper folders keep their real parent. The root container and its system
// folders are not included.
func (s *Store) ListFolders() ([]FolderInfo, error) {
	nodes, err := s.descendants(s.ipmSubtree())
	if err != nil {
		return nil, err
	}
	var out []FolderInfo
	for _, n := range nodes {
		props, err := s.GetFolderProperties(n.id, mapi.PrDisplayName, mapi.PrAttrHidden)
		if err != nil {
			return nil, err
		}
		if boolProp(props, mapi.PrAttrHidden) {
			continue
		}
		sub, err := s.folderSubscribed(n.id)
		if err != nil {
			return nil, err
		}
		dn, _ := stringProp(props, mapi.PrDisplayName)
		fi := FolderInfo{ID: n.id, DisplayName: dn, Subscribed: sub}
		if n.parent != s.ipmSubtree() {
			p := n.parent
			fi.ParentID = &p
		}
		out = append(out, fi)
	}
	return out, nil
}

// FolderInfoByID reads one folder's info by id, whatever the visible tree shows.
// ListFolders serves the tree a client browses, so it omits a hidden folder and
// every folder outside the IPM subtree. A folder addressed BY ID is a different
// question from that tree: a surface that resolves an id must not report a folder
// the mailbox holds as absent. ParentID carries the folder's real parent, including
// one outside the IPM subtree; it is nil only for a folder directly under the
// subtree, matching ListFolders.
func (s *Store) FolderInfoByID(folderID int64) (FolderInfo, bool, error) {
	var parent int64
	err := s.objdb.QueryRow(
		`SELECT parent_id FROM folders WHERE folder_id=? AND is_deleted=0`, folderID).Scan(&parent)
	if errors.Is(err, sql.ErrNoRows) {
		return FolderInfo{}, false, nil
	}
	if err != nil {
		return FolderInfo{}, false, err
	}
	name, err := s.folderDisplayName(folderID)
	if err != nil {
		return FolderInfo{}, false, err
	}
	sub, err := s.folderSubscribed(folderID)
	if err != nil {
		return FolderInfo{}, false, err
	}
	fi := FolderInfo{ID: folderID, DisplayName: name, Subscribed: sub}
	if parent != s.ipmSubtree() {
		fi.ParentID = &parent
	}
	return fi, true, nil
}

// CountChildFolders counts a folder's live child folders, whatever the visible
// tree shows. It answers for a folder the tree omits, where counting the listing's
// rows would report 0 for a folder that has children.
func (s *Store) CountChildFolders(folderID int64) (int, error) {
	ids, err := s.childFolderIDs(folderID)
	return len(ids), err
}

// RenameFolder moves a folder under newParent (nil for the top level) and sets
// its display name. It reports ErrNotFound when the folder is missing.
func (s *Store) RenameFolder(folderID int64, newParent *int64, newName string) error {
	// Renaming or reparenting a folder the store provisions itself would leave
	// every surface that addresses it by PrivateFID_* constant pointing at a
	// folder the user no longer recognises, so no protocol may.
	if s.isBuiltinFolder(folderID) {
		return ErrBuiltinFolder
	}
	parentFID := s.ipmSubtree()
	if newParent != nil {
		parentFID = *newParent
		// Reparenting a folder into itself or one of its own descendants would
		// make the folder its own ancestor (an unwalkable cycle); refuse it, as
		// CopyFolder does. folderSubtreeIDs includes the folder itself, so this
		// catches both the self-move and the descendant-move.
		subtree, err := s.folderSubtreeIDs(folderID)
		if err != nil {
			return err
		}
		if slices.Contains(subtree, parentFID) {
			return ErrFolderCycle
		}
	}
	if err := s.reparentFolder(folderID, parentFID, newName); err != nil {
		return err
	}
	// Keep the index projection's name in step where a row exists.
	if _, err := s.idxdb.Exec(`UPDATE folders SET name=? WHERE folder_id=?`, newName, folderID); err != nil {
		return err
	}
	s.publishChange("folder", 0, "")
	return nil
}

// reparentFolder moves a live folder under parentFID with the display name
// newName and, when that changes its parent, counts the move in both parents'
// hierarchy counters. It reports ErrNotFound when the folder is missing, and
// ErrFolderExists when another live child of parentFID already carries newName
// ([MS-OXCFOLD] 3.2.5.2). The name is checked and written in one transaction, so
// a second writer cannot take it between the check and the write.
func (s *Store) reparentFolder(folderID, parentFID int64, newName string) (err error) {
	tx, err := s.objdb.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	var oldParent sql.NullInt64
	err = tx.QueryRow(`SELECT parent_id FROM folders WHERE folder_id=? AND is_deleted=0`, folderID).Scan(&oldParent)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if err := siblingNameFree(tx, parentFID, folderID, newName); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE folders SET parent_id=? WHERE folder_id=?`, parentFID, folderID); err != nil {
		return err
	}
	if err := countReparent(tx, oldParent, parentFID); err != nil {
		return err
	}
	if err := s.insertProps(tx, "folder_properties", "folder_id", folderID, mapi.PropertyValues{
		{Tag: mapi.PrDisplayName, Value: newName},
		{Tag: mapi.PrLastModificationTime, Value: mapi.UnixToNTTime(time.Now())},
	}); err != nil {
		return err
	}
	return tx.Commit()
}

// countReparent counts a folder leaving oldParent for newParent in both
// hierarchy counters; a folder that stays where it was changes neither.
func countReparent(tx *sql.Tx, oldParent sql.NullInt64, newParent int64) error {
	if oldParent.Valid && oldParent.Int64 == newParent {
		return nil
	}
	if oldParent.Valid {
		if err := countSubfolderChange(tx, oldParent.Int64); err != nil {
			return err
		}
	}
	return countSubfolderChange(tx, newParent)
}

// SetFolderName renames a folder in place: it updates the display name and the
// index projection's name (keeping the IMAP listing in step) without changing the
// folder's parent, the half of RenameFolder a pure rename needs. It refuses a
// name already held by a live sibling (ErrFolderExists) so name-based resolution
// stays unambiguous, and reports ErrNotFound when the folder is missing. A folder
// the store provisions itself refuses with ErrBuiltinFolder, as RenameFolder does,
// so no protocol renames it by either path.
func (s *Store) SetFolderName(folderID int64, newName string) error {
	if s.isBuiltinFolder(folderID) {
		return ErrBuiltinFolder
	}
	var parentFID int64
	err := s.objdb.QueryRow(
		`SELECT parent_id FROM folders WHERE folder_id=? AND is_deleted=0`, folderID).Scan(&parentFID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	var parentArg *int64
	if parentFID != s.ipmSubtree() {
		parentArg = &parentFID
	}
	if existing, ok, err := s.FolderByName(parentArg, newName); err != nil {
		return err
	} else if ok && existing != folderID {
		return ErrFolderExists
	}
	if err := s.SetFolderProperties(folderID,
		mapi.PropertyValues{{Tag: mapi.PrDisplayName, Value: newName}}); err != nil {
		return err
	}
	_, err = s.idxdb.Exec(`UPDATE folders SET name=? WHERE folder_id=?`, newName, folderID)
	return err
}

// DeleteFolder removes a folder and its descendants: the object subtree (a
// foreign-key cascade drops child folders, messages, and property bags) and
// the matching index rows, mappings, and cached eml files. It reports
// ErrNotFound when no such folder exists.
//
// A built-in folder is refused with ErrBuiltinFolder. The store provisions the
// hierarchy every surface addresses by PrivateFID_* constant, and the cascade
// would take every message in it, so removing one is not a user operation on any
// protocol.
func (s *Store) DeleteFolder(folderID int64) error {
	if s.isBuiltinFolder(folderID) {
		return ErrBuiltinFolder
	}
	if isRoot, rErr := s.IsRSSRootFolder(folderID); rErr != nil {
		return rErr
	} else if isRoot {
		return ErrReadOnlyFolder
	}
	subtree, err := s.folderSubtreeIDs(folderID)
	if err != nil {
		return err
	}
	if len(subtree) == 0 {
		return ErrNotFound
	}
	// The folder rows go, and the foreign key takes every message with them, so
	// the mail has to leave first. Recoverable Items is the dumpster every other
	// hard delete routes to, and a folder delete is no different.
	if err := s.dumpsterSubtree(subtree); err != nil {
		return err
	}
	if err := s.deleteFolderRow(folderID); err != nil {
		return err
	}
	if err := s.cleanupDeletedSubtree(subtree); err != nil {
		return err
	}
	s.publishChange("folder", 0, "")
	return nil
}

func (s *Store) cleanupDeletedSubtree(subtree []int64) error {
	for _, fid := range subtree {
		if _, err := s.objdb.Exec(`DELETE FROM imap_metadata WHERE folder_id=?`, fid); err != nil {
			return err
		}
		if _, err := s.objdb.Exec(`DELETE FROM rss_feeds WHERE folder_id=?`, fid); err != nil {
			return err
		}
		if err := s.dropIndexFolder(fid); err != nil {
			return err
		}
	}
	return nil
}

// deleteFolderRow removes a folder's row, and with it its subtree, and counts the
// removal in its parent's hierarchy counter. It reports ErrNotFound when the
// folder is missing.
func (s *Store) deleteFolderRow(folderID int64) (err error) {
	tx, err := s.objdb.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	var parent sql.NullInt64
	err = tx.QueryRow(`SELECT parent_id FROM folders WHERE folder_id=?`, folderID).Scan(&parent)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM folders WHERE folder_id=?`, folderID); err != nil {
		return err
	}
	if parent.Valid {
		if err := countSubfolderChange(tx, parent.Int64); err != nil {
			return err
		}
	}
	err = insertEWSEventTx(tx, EWSEvent{EventType: EWSEventDeleted, FolderID: folderID, OldFolderID: parent.Int64, IsFolder: true})
	if err != nil {
		return err
	}
	return tx.Commit()
}

// CopyFolder copies the folder srcFolderID under newParent with the display name
// newName and returns the new folder's id. The folder's messages are re-filed into
// the copy (preserving each message's flags and received date); with recursive
// set, its live subfolders are copied depth-first, each under the new folder.
// Copying a folder into its own subtree is refused with ErrFolderCycle (it would
// recurse without end). v1 carries the display name and contents; other
// folder-level properties are not yet copied.
func (s *Store) CopyFolder(srcFolderID, newParent int64, newName string, recursive bool) (int64, error) {
	exists, err := s.FolderExists(srcFolderID)
	if err != nil {
		return 0, err
	}
	if !exists {
		return 0, ErrNotFound
	}
	subtree, err := s.folderSubtreeIDs(srcFolderID)
	if err != nil {
		return 0, err
	}
	if slices.Contains(subtree, newParent) {
		return 0, ErrFolderCycle
	}
	return s.copyFolderInto(srcFolderID, newParent, newName, recursive)
}

// copyFolderInto is the recursion body of CopyFolder, run after the cycle check.
func (s *Store) copyFolderInto(srcFolderID, newParent int64, newName string, recursive bool) (int64, error) {
	newID, err := s.CreateFolder(&newParent, newName)
	if err != nil {
		return 0, err
	}
	if err := s.copyFolderMessages(srcFolderID, newID); err != nil {
		return 0, err
	}
	if !recursive {
		return newID, nil
	}
	if err := s.copySubfolders(srcFolderID, newID); err != nil {
		return 0, err
	}
	return newID, nil
}

// copyFolderMessages re-files every message from one folder into another,
// preserving each message's flags and received date.
func (s *Store) copyFolderMessages(srcFolderID, dstFolderID int64) error {
	msgs, err := s.ListMessages(srcFolderID)
	if err != nil {
		return err
	}
	for _, m := range msgs {
		raw, err := s.GetMessageRaw(srcFolderID, m.UID)
		if err != nil {
			return err
		}
		if _, err := s.AppendMessage(dstFolderID, raw, m.InternalDate, m.Flags); err != nil {
			return err
		}
	}
	return nil
}

// copySubfolders copies each direct subfolder's whole subtree under the new
// parent, keeping each one's display name.
func (s *Store) copySubfolders(srcFolderID, dstFolderID int64) error {
	children, err := s.childFolderIDs(srcFolderID)
	if err != nil {
		return err
	}
	for _, childID := range children {
		props, err := s.GetFolderProperties(childID, mapi.PrDisplayName)
		if err != nil {
			return err
		}
		childName, _ := stringProp(props, mapi.PrDisplayName)
		if _, err := s.copyFolderInto(childID, dstFolderID, childName, true); err != nil {
			return err
		}
	}
	return nil
}

// childFolderIDs returns the ids of a folder's direct, live subfolders.
func (s *Store) childFolderIDs(folderID int64) (_ []int64, err error) {
	rows, err := s.objdb.Query(`SELECT folder_id FROM folders WHERE parent_id=? AND is_deleted=0`, folderID)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// requireLiveFolder reports ErrNotFound when folderID names no live folder. A
// sync must check this before it reads the folder's rows: an empty result for a
// folder that is not there reads as "every object the client holds was deleted",
// and the client acts on that by discarding its copies.
func (s *Store) requireLiveFolder(folderID int64) error {
	ok, err := s.FolderExists(folderID)
	if err != nil {
		return err
	}
	if !ok {
		return ErrNotFound
	}
	return nil
}

// FolderExists reports whether a live (non-deleted) folder with the given id
// exists in the object store.
func (s *Store) FolderExists(folderID int64) (bool, error) {
	var dummy int
	err := s.objdb.QueryRow(
		`SELECT 1 FROM folders WHERE folder_id=? AND is_deleted=0`, folderID).Scan(&dummy)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// SetSubscribed sets a folder's IMAP subscription state, creating the folder's
// index row if it does not yet exist. It reports ErrNotFound when no such
// folder exists in the object store.
func (s *Store) SetSubscribed(folderID int64, subscribed bool) (err error) {
	var dummy int
	err = s.objdb.QueryRow(
		`SELECT 1 FROM folders WHERE folder_id=? AND is_deleted=0`, folderID).Scan(&dummy)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	tx, err := s.idxdb.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	if err := s.ensureIndexFolder(tx, folderID); err != nil {
		return err
	}
	unsub := 0
	if !subscribed {
		unsub = 1
	}
	if _, err := tx.Exec(`UPDATE folders SET unsub=? WHERE folder_id=?`, unsub, folderID); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.publishChange("subscribe", 0, "")
	return nil
}

// replicaGUID returns the mailbox replica GUID recorded at creation, used to
// stamp change keys on newly created folders.
func (s *Store) replicaGUID() (mapi.GUID, error) {
	str, err := s.storeGUID()
	if err != nil {
		return mapi.GUID{}, err
	}
	return mapi.ParseGUID(str)
}

// folderDisplayName returns a folder's PR_DISPLAY_NAME, or "" when unset.
func (s *Store) folderDisplayName(folderID int64) (string, error) {
	props, err := s.GetFolderProperties(folderID, mapi.PrDisplayName)
	if err != nil {
		return "", err
	}
	dn, _ := stringProp(props, mapi.PrDisplayName)
	return dn, nil
}

// folderSubscribed reports a folder's subscription state from the index. A
// folder with no index row yet is subscribed by default (unsub defaults to 0).
func (s *Store) folderSubscribed(folderID int64) (bool, error) {
	var unsub int
	err := s.idxdb.QueryRow(`SELECT unsub FROM folders WHERE folder_id=?`, folderID).Scan(&unsub)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return unsub == 0, nil
}

// descendants returns the non-deleted, non-search folders beneath root
// (excluding root itself), walking the parent links, ordered by id.
func (s *Store) descendants(root int64) (_ []folderNode, err error) {
	const q = `
		WITH RECURSIVE sub(folder_id, parent_id) AS (
			SELECT folder_id, parent_id FROM folders
				WHERE parent_id=? AND is_deleted=0 AND is_search=0
			UNION ALL
			SELECT f.folder_id, f.parent_id FROM folders f
				JOIN sub ON f.parent_id = sub.folder_id
				WHERE f.is_deleted=0 AND f.is_search=0
		)
		SELECT folder_id, parent_id FROM sub ORDER BY folder_id`
	rows, err := s.objdb.Query(q, root)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	var out []folderNode
	for rows.Next() {
		var n folderNode
		var parent sql.NullInt64
		if err := rows.Scan(&n.id, &parent); err != nil {
			return nil, err
		}
		n.parent = parent.Int64
		out = append(out, n)
	}
	return out, rows.Err()
}

// folderSubtreeIDs returns folderID and all its descendant folder ids
// (deleted folders excluded), or an empty slice when the folder does not exist.
func (s *Store) folderSubtreeIDs(folderID int64) (_ []int64, err error) {
	const q = `
		WITH RECURSIVE sub(folder_id) AS (
			SELECT folder_id FROM folders WHERE folder_id=? AND is_deleted=0
			UNION ALL
			SELECT f.folder_id FROM folders f
				JOIN sub ON f.parent_id = sub.folder_id WHERE f.is_deleted=0
		)
		SELECT folder_id FROM sub`
	rows, err := s.objdb.Query(q, folderID)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// dropIndexFolder removes a folder's index rows, mappings, and cached eml
// files. A folder with no index rows (lazily created) is not an error.
func (s *Store) dropIndexFolder(folderID int64) (err error) {
	msgs, err := s.listFolderIndexMids(folderID)
	if err != nil {
		return err
	}
	for _, m := range msgs {
		if err := s.dropFolderMessageMapping(m.id); err != nil {
			return err
		}
	}
	if _, err := s.idxdb.Exec(`DELETE FROM messages WHERE folder_id=?`, folderID); err != nil {
		return err
	}
	if _, err := s.idxdb.Exec(`DELETE FROM folders WHERE folder_id=?`, folderID); err != nil {
		return err
	}
	for _, m := range msgs {
		s.removeEML(m.mid)
	}
	return nil
}

type indexMid struct {
	id  int64
	mid string
}

func (s *Store) listFolderIndexMids(folderID int64) (_ []indexMid, err error) {
	rows, err := s.idxdb.Query(`SELECT message_id, mid_string FROM messages WHERE folder_id=?`, folderID)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	var msgs []indexMid
	for rows.Next() {
		var m indexMid
		if err := rows.Scan(&m.id, &m.mid); err != nil {
			return nil, err
		}
		msgs = append(msgs, m)
	}
	return msgs, rows.Err()
}

func (s *Store) dropFolderMessageMapping(messageID int64) error {
	if _, err := s.idxdb.Exec(`DELETE FROM mapping WHERE message_id=?`, messageID); err != nil {
		return err
	}
	return deleteFTS(s.idxdb, messageID)
}

// boolProp reads a boolean-typed property, reporting false when absent or not a
// bool.
func boolProp(props mapi.PropertyValues, tag mapi.PropTag) bool {
	if v, ok := props.Get(tag); ok {
		if b, ok := v.(bool); ok {
			return b
		}
	}
	return false
}

// IsBuiltinFolder reports whether folderID is one the store provisions itself, so
// a surface can refuse an operation on one before deciding what to do with it.
func (s *Store) IsBuiltinFolder(folderID int64) bool { return s.isBuiltinFolder(folderID) }

// isBuiltinFolder reports whether folderID is one the store provisions itself.
// The private and public hierarchies number their folders separately and the
// ranges overlap, so the store's own kind decides which table to consult.
func (s *Store) isBuiltinFolder(folderID int64) bool {
	table := builtinFolders
	if s.kind == storePublic {
		table = builtinPublicFolders
	}
	for _, f := range table {
		// #nosec G115 -- every fid in these tables is a compile-time constant below PrivateFIDUnassignedStart, far inside int64
		if int64(f.fid) == folderID {
			return true
		}
	}
	return false
}

// dumpsterSubtree moves every message of the folders about to be removed into
// Recoverable Items, soft-deleted. Without it the folder row's cascade destroys
// the mail outright, which no other delete path in the store does.
//
// A public store has no Deleted Items, so there the messages go with the folder,
// as they did before.
func (s *Store) dumpsterSubtree(subtree []int64) error {
	if s.kind != storePrivate {
		return s.dumpsterPublicSubtree(subtree)
	}
	trash := int64(mapi.PrivateFIDDeletedItems)
	for _, fid := range subtree {
		if fid == trash {
			continue // already where the mail is being moved to
		}
		if err := s.moveSubtreeMessagesTo(fid, trash); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) moveSubtreeMessagesTo(fid, dstFID int64) error {
	ids, err := s.allFolderMessageIDs(fid)
	if err != nil {
		return err
	}
	for _, id := range ids {
		// Soft-delete first only for live items; Purges(2), Versions(3), and
		// DiscoveryHolds(4) keep their lifecycle state intact.
		if err := s.SoftDeleteObject(id); err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		if _, err := s.objdb.Exec(
			`UPDATE messages SET parent_fid=? WHERE message_id=?`, dstFID, id); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) dumpsterPublicSubtree(subtree []int64) error {
	for _, fid := range subtree {
		if err := s.preservePublicFolderMessages(fid); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) preservePublicFolderMessages(fid int64) error {
	ids, err := s.allFolderMessageIDs(fid)
	if err != nil {
		return err
	}
	for _, id := range ids {
		doc, dErr := s.StoreHoldDocument(id)
		if dErr != nil {
			continue
		}
		dec := ResolveHoldDecision(s.dir, doc)
		if !dec.Protected {
			continue
		}
		if err := s.SoftDeleteObject(id); err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		targetState := DeletedStatePurgedHeld
		if dec.QueryHold {
			targetState = DeletedStateDiscoveryHold
		}
		if _, uErr := s.objdb.Exec(
			`UPDATE messages SET parent_fid=?, is_deleted=? WHERE message_id=?`,
			int64(mapi.PublicFIDIPMSubtree), targetState, id); uErr != nil {
			return uErr
		}
	}
	return nil
}

// allFolderMessageIDs lists every message a folder holds, live or already in its
// own dumpster and of either associated class, because all of them are lost when
// the folder row goes.
func (s *Store) allFolderMessageIDs(folderID int64) (_ []int64, err error) {
	rows, err := s.objdb.Query(`SELECT message_id FROM messages WHERE parent_fid=?`, folderID)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// FolderIsUnder reports whether folderID sits at or below ancestor, walking the
// STORED parent chain. A caller must not decide that from where it believes the
// folder is: the answer chooses between moving a folder to Deleted Items and
// removing it for good.
func (s *Store) FolderIsUnder(folderID, ancestor int64) (bool, error) {
	for id := folderID; id != 0; {
		if id == ancestor {
			return true, nil
		}
		var parent sql.NullInt64
		err := s.objdb.QueryRow(`SELECT parent_id FROM folders WHERE folder_id=?`, id).Scan(&parent)
		if errors.Is(err, sql.ErrNoRows) {
			return false, ErrNotFound
		}
		if err != nil {
			return false, err
		}
		if !parent.Valid || parent.Int64 == id {
			return false, nil
		}
		id = parent.Int64
	}
	return false, nil
}
