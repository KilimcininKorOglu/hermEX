package rop

import (
	"errors"
	"strings"

	"hermex/internal/ext"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

// pullFolderString reads one string in the encoding the request's UseUnicode
// byte selects. The folder ROPs carry that byte once and every string after it
// follows the same encoding.
func pullFolderString(p *ext.Pull, useUnicode uint8) (string, error) {
	if useUnicode != 0 {
		return p.Unicode()
	}
	return p.String8()
}

// createFolderRequest is a parsed RopCreateFolder request ([MS-OXCFOLD] 2.2.1.2).
type createFolderRequest struct {
	ohindex      uint8
	folderType   uint8
	openExisting bool
	name         string
	comment      string
}

// The RopCreateFolder FolderType values ([MS-OXCFOLD] 2.2.1.2.1).
const (
	folderTypeGeneric uint8 = 1
	folderTypeSearch  uint8 = 2
)

// pullCreateFolderRequest reads a RopCreateFolder request. Every field before the
// strings is one byte, the Reserved byte included.
func pullCreateFolderRequest(p *ext.Pull) (createFolderRequest, bool) {
	var r createFolderRequest
	head, err := p.Raw(5) // OutputHandleIndex, FolderType, UseUnicode, OpenExisting, Reserved
	if err != nil {
		return r, false
	}
	r.ohindex, r.folderType, r.openExisting = head[0], head[1], head[3] != 0
	name, e1 := pullFolderString(p, head[2])
	comment, e2 := pullFolderString(p, head[2])
	r.name, r.comment = name, comment
	return r, e1 == nil && e2 == nil
}

// ropCreateFolder handles RopCreateFolder ([MS-OXCFOLD] 2.2.1.2): it creates a
// subfolder under the folder at the input handle and opens it at the output
// handle. A name already taken is refused with ecDuplicateName unless the request
// asks to open an existing folder, which then opens that one. As Exchange 2010
// and later do, the response always reports IsExistingFolder as 0, so it ends
// after that byte.
func (s *Session) ropCreateFolder(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	req, framed := pullCreateFolderRequest(p)
	if !framed {
		return false
	}
	if req.folderType != folderTypeGeneric && req.folderType != folderTypeSearch {
		writeErr(out, ropCreateFolder, req.ohindex, ecInvalidParam)
		return true
	}
	folder, ok := s.openFolder(out, ropCreateFolder, handles, hindex, req.ohindex)
	if !ok {
		return true
	}
	if ec := createFolderParentError(folder); ec != ecSuccess {
		writeErr(out, ropCreateFolder, req.ohindex, ec)
		return true
	}
	if s.denyWrite(out, ropCreateFolder, req.ohindex, folder.store, folder.folderID, mapi.FrightsCreateSubfolder) {
		return true
	}
	grantUser := s.folderCreatorGrantUser(folder.store)
	folderID, ec := createOrOpenFolder(folder, req, grantUser)
	if ec != ecSuccess {
		writeErr(out, ropCreateFolder, req.ohindex, ec)
		return true
	}
	h := s.alloc(&object{kind: kindFolder, store: folder.store, folderID: folderID, rights: s.rightsFor(folder.store)})
	setHandle(handles, req.ohindex, h)
	out.Uint8(ropCreateFolder)
	out.Uint8(req.ohindex)
	out.Uint32(ecSuccess)
	// #nosec G115 -- a store id crosses SQLite's signed 64-bit column; both widths hold the same bits and the value round-trips exactly
	out.Uint64(uint64(mapi.MakeEIDEx(1, uint64(folderID)))) // FolderId (EID, matching RopLogon's encoding)
	out.Uint8(0)                                            // IsExistingFolder
	return true
}

// createFolderParentError refuses a parent that cannot hold a new folder: a
// search folder holds only the results of its search.
func createFolderParentError(parent *object) uint32 {
	isSearch, err := parent.store.IsSearchFolder(parent.folderID)
	switch {
	case errors.Is(err, objectstore.ErrNotFound):
		return ecNotFound
	case err != nil:
		return ecError
	case isSearch:
		return ecNotSupported
	}
	return ecSuccess
}

// createOrOpenFolder creates the requested subfolder of parent, or returns the
// existing one of that name when the request allows it and the existing folder is
// of the requested type. delegate names the creator when a delegate logon creates
// the folder, and is empty for the owner.
func createOrOpenFolder(parent *object, req createFolderRequest, delegate string) (int64, uint32) {
	existing, found, err := parent.store.FolderByName(&parent.folderID, req.name)
	if err != nil {
		return 0, ecError
	}
	if found {
		return openExistingFolder(parent.store, existing, req)
	}
	var folderID int64
	if req.folderType == folderTypeSearch {
		folderID, err = parent.store.CreateSearchFolder(parent.folderID, req.name)
	} else {
		folderID, err = parent.store.CreateFolder(&parent.folderID, req.name)
	}
	if err != nil {
		return 0, ecError
	}
	if err := initNewFolder(parent.store, parent.folderID, folderID, req, delegate); err != nil {
		return 0, ecError
	}
	return folderID, ecSuccess
}

func (s *Session) folderCreatorGrantUser(store *objectstore.Store) string {
	if store.IsPublic() {
		return strings.ToLower(strings.TrimSpace(s.owner))
	}
	if caller, delegate := s.delegateCallers[store]; delegate {
		return caller
	}
	return ""
}

// openExistingFolder answers a create whose name is taken: the existing folder is
// opened only when the request asks for it and the folder is of the requested
// type, else the name is a duplicate.
func openExistingFolder(store *objectstore.Store, fid int64, req createFolderRequest) (int64, uint32) {
	if !req.openExisting {
		return 0, ecDuplicateName
	}
	props, err := store.FolderComputedProps(fid)
	if err != nil {
		return 0, ecError
	}
	v, _ := props.Get(mapi.PrFolderType)
	if t, _ := v.(int32); t != int32(req.folderType) {
		return 0, ecDuplicateName
	}
	return fid, ecSuccess
}

// creatorRights is what a delegate holds on a folder they created: owner rights,
// so the folder they made stays theirs to use, share and delete.
var creatorRights = mapi.NormalizeRights(mapi.RightsAll, false)

// initNewFolder stores the request's comment on a new folder and, when a delegate
// created it, grants that delegate owner rights on it. Without the grant a
// delegate whose rights came from the parent could not open the folder they had
// just made.
func initNewFolder(store *objectstore.Store, parentFID, fid int64, req createFolderRequest, delegate string) error {
	if req.comment != "" {
		if err := store.SetFolderProperties(fid, mapi.PropertyValues{{Tag: mapi.PrComment, Value: req.comment}}); err != nil {
			return err
		}
	}
	if store.IsPublic() {
		if err := store.CopyPermissions(parentFID, fid); err != nil {
			return err
		}
	}
	if delegate == "" {
		return nil
	}
	return store.ModifyPermissions(fid, false, []objectstore.PermissionChange{
		{Op: objectstore.PermAdd, Username: delegate, Rights: creatorRights},
	})
}

// ropDeleteFolder handles RopDeleteFolder ([MS-OXCFOLD] 2.2.1.2): it deletes the
// folder identified by fid. v1 does only synchronous, single-folder delete.
func (s *Session) ropDeleteFolder(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	e1 := p.Skip(1)       // DeleteFlags (e.g. DEL_MESSAGES, DEL_FOLDERS)
	fid, e2 := p.Uint64() // FolderId
	if e1 != nil || e2 != nil {
		return false
	}
	folder, ok := s.openFolder(out, ropDeleteFolder, handles, hindex, hindex)
	if !ok {
		return true
	}
	// #nosec G115 -- a store id crosses SQLite's signed 64-bit column; both widths hold the same bits and the value round-trips exactly
	targetFID := int64(mapi.EID(fid).GCValue())
	if folder.store.IsPublic() && targetFID < int64(mapi.PublicFIDUnassignedStart) {
		writeErr(out, ropDeleteFolder, hindex, ecAccessDenied)
		return true
	}
	// Deleting a folder requires owner rights on the folder being removed.
	if s.denyWrite(out, ropDeleteFolder, hindex, folder.store, targetFID, mapi.FrightsOwner) {
		return true
	}
	if err := folder.store.DeleteFolder(targetFID); err != nil {
		writeErr(out, ropDeleteFolder, hindex, ecError)
		return true
	}
	out.Uint8(ropDeleteFolder)
	out.Uint8(hindex)
	out.Uint32(ecSuccess)
	out.Uint8(0) // PartialCompletion
	return true
}

type moveFolderReq struct {
	dhindex uint8
	fid     uint64
	newName string
}

func pullMoveFolderRequest(p *ext.Pull) (moveFolderReq, bool) {
	dhindex, e1 := p.Uint8() // DestHandleIndex (handle to the new parent folder)
	e2 := p.Skip(1)          // WantAsynchronous
	uv, e3 := p.Uint8()      // UseUnicode
	fid, e4 := p.Uint64()
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil {
		return moveFolderReq{}, false
	}
	newName, e5 := pullFolderString(p, uv)
	if e5 != nil {
		return moveFolderReq{}, false
	}
	return moveFolderReq{dhindex: dhindex, fid: fid, newName: newName}, true
}

// ropMoveFolder handles RopMoveFolder ([MS-OXCFOLD] 2.2.1.3): it moves/renames a
// folder by changing its parent and/or display name. v1 always synchronous.
func (s *Session) ropMoveFolder(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	req, framed := pullMoveFolderRequest(p)
	if !framed {
		return false
	}
	folder, ok := s.openFolder(out, ropMoveFolder, handles, hindex, hindex)
	if !ok {
		return true
	}
	// #nosec G115 -- a store id crosses SQLite's signed 64-bit column; both widths hold the same bits and the value round-trips exactly
	movedFID := int64(mapi.EID(req.fid).GCValue())
	if folder.store.IsPublic() && movedFID < int64(mapi.PublicFIDUnassignedStart) {
		writeErr(out, ropMoveFolder, hindex, ecAccessDenied)
		return true
	}
	if s.denyWrite(out, ropMoveFolder, hindex, folder.store, movedFID, mapi.FrightsOwner) {
		return true
	}
	newParent, ok := s.moveFolderParent(out, folder, handles, hindex, req.dhindex)
	if !ok {
		return true
	}
	if err := moveOrRename(folder.store, movedFID, newParent, req.newName); err != nil {
		writeErr(out, ropMoveFolder, hindex, folderMoveErrorCode(err))
		return true
	}
	out.Uint8(ropMoveFolder)
	out.Uint8(hindex)
	out.Uint32(ecSuccess)
	out.Uint8(0) // PartialCompletion
	return true
}

// moveOrRename applies a RopMoveFolder: a nil parent renames in place.
// RenameFolder reads a nil parent as the IPM subtree root, which would reparent
// the folder there without the CreateSubfolder check a real reparent passes.
func moveOrRename(st *objectstore.Store, fid int64, newParent *int64, name string) error {
	if newParent == nil {
		return st.SetFolderName(fid, name)
	}
	return st.RenameFolder(fid, newParent, name)
}

// folderMoveErrorCode maps a failed folder move to its ROP error: a sibling
// already holding the name is ecDuplicateName ([MS-OXCFOLD] 3.2.5.2), anything
// else a generic failure.
func folderMoveErrorCode(err error) uint32 {
	if errors.Is(err, objectstore.ErrFolderExists) {
		return ecDuplicateName
	}
	return ecError
}

// emptyFolderContents soft-deletes every message in the folder and removes every
// subfolder subtree. Removing a subfolder takes owner rights on it, the right
// RopDeleteFolder requires, so a delegate holding only DeleteAny on the parent
// keeps the subfolders it does not own. The returned flag is the
// PartialCompletion the response carries: 1 when any single removal failed or was
// refused. An error means the folder could not be enumerated at all, which is a
// failed ROP rather than a partial one.
func (s *Session) emptyFolderContents(folder *object) (uint8, error) {
	var partial uint8
	msgs, err := folder.store.ListMessages(folder.folderID)
	if err != nil {
		return 0, err
	}
	for _, m := range msgs {
		if err := folder.store.SoftDeleteObject(m.ID); err != nil {
			partial = 1
		}
	}
	children, err := childFolders(folder.store, folder.folderID)
	if err != nil {
		return 0, err
	}
	for _, c := range children {
		if ok, err := s.authorize(folder.store, c.ID, mapi.FrightsOwner); err != nil || !ok {
			partial = 1
			continue
		}
		if err := folder.store.DeleteFolder(c.ID); err != nil {
			partial = 1
		}
	}
	return partial, nil
}

// moveFolderParent resolves the destination handle a move reparents under. A nil
// parent means the request only renames, which is what a destination handle
// naming something other than a folder asks for.
//
// A reparent files the folder under a new parent. RenameFolder runs through the
// source store, so the new parent must be the same physical mailbox (a
// cross-mailbox reparent would collide on well-known ids); the caller then needs
// CreateSubfolder on that parent. ok is false when the response was already
// written.
func (s *Session) moveFolderParent(out *ext.Push, folder *object, handles []uint32, hindex, dhindex uint8) (*int64, bool) {
	dest := s.get(handleAt(handles, dhindex))
	if dest == nil || dest.kind != kindFolder {
		return nil, true
	}
	if dest.store == nil || folder.store.Dir() != dest.store.Dir() {
		writeErr(out, ropMoveFolder, hindex, ecNotSupported)
		return nil, false
	}
	if s.denyWrite(out, ropMoveFolder, hindex, dest.store, dest.folderID, mapi.FrightsCreateSubfolder) {
		return nil, false
	}
	return &dest.folderID, true
}

// ropCopyFolder handles RopCopyFolder ([MS-OXCFOLD] 2.2.1.4): it copies the folder
// identified by fid (with its messages, and, when WantRecursive is set, its
// subfolders) under the destination folder at DestHandleIndex, with the supplied
// new name. Copying a folder into its own subtree is refused with
// MAPI_E_FOLDER_CYCLE. v1 is always synchronous.
func (s *Session) ropCopyFolder(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	dhindex, e0 := p.Uint8()
	_ /* wantAsync */, e1 := p.Uint8()
	wantRecursive, e2 := p.Uint8()
	uv, e3 := p.Uint8()
	fid, e4 := p.Uint64()
	if e0 != nil || e1 != nil || e2 != nil || e3 != nil || e4 != nil {
		return false
	}
	newName, e5 := pullFolderString(p, uv)
	if e5 != nil {
		return false
	}

	folder, ok := s.openFolder(out, ropCopyFolder, handles, hindex, hindex)
	if !ok {
		return true
	}
	// #nosec G115 -- a store id crosses SQLite's signed 64-bit column; both widths hold the same bits and the value round-trips exactly
	copiedFID := int64(mapi.EID(fid).GCValue())
	dest, ok := s.copyFolderDestination(out, folder, copiedFID, handles, hindex, dhindex)
	if !ok {
		return true
	}
	if _, err := copyFolderWithinQuota(folder.store, copiedFID, dest.folderID, newName, wantRecursive != 0); err != nil {
		writeErr(out, ropCopyFolder, hindex, folderCopyError(err))
		return true
	}
	out.Uint8(ropCopyFolder)
	out.Uint8(hindex)
	out.Uint32(ecSuccess)
	out.Uint8(0) // PartialCompletion
	return true
}

// copyFolderDestination gates both sides of a folder copy and resolves the
// destination parent. ok is false when the response was already written.
//
// Copying a folder reads its contents, so it requires ReadAny on the folder
// being copied (denyWrite gates an arbitrary right, not only writes). The copy
// runs through the source store, so it lands under a parent in the same physical
// mailbox (a cross-mailbox copy would collide on well-known ids), and creating
// the new subfolder there needs CreateSubfolder. For an owner both authorize
// checks short-circuit.
func (s *Session) copyFolderDestination(out *ext.Push, folder *object, copiedFID int64, handles []uint32, hindex, dhindex uint8) (*object, bool) {
	if s.denyWrite(out, ropCopyFolder, hindex, folder.store, copiedFID, mapi.FrightsReadAny) {
		return nil, false
	}
	dest, ok := s.openFolder(out, ropCopyFolder, handles, dhindex, hindex)
	if !ok {
		return nil, false
	}
	if folder.store.Dir() != dest.store.Dir() {
		writeErr(out, ropCopyFolder, hindex, ecNotSupported)
		return nil, false
	}
	if s.denyWrite(out, ropCopyFolder, hindex, dest.store, dest.folderID, mapi.FrightsCreateSubfolder) {
		return nil, false
	}
	return dest, true
}

// folderCopyError maps a store copy failure to its ROP return code.
func folderCopyError(err error) uint32 {
	switch {
	case errors.Is(err, objectstore.ErrFolderCycle):
		return ecFolderCycle
	case errors.Is(err, objectstore.ErrNotFound):
		return ecNotFound
	case errors.Is(err, errQuotaExceeded):
		return ecQuotaExceeded
	}
	return ecError
}

// copyFolderWithinQuota copies a folder unless the mailbox is past its receive
// quota, since the copy adds every message the folder holds.
func copyFolderWithinQuota(st *objectstore.Store, fid, destFID int64, name string, recursive bool) (int64, error) {
	over, err := st.OverReceiveQuota()
	if err != nil {
		return 0, err
	}
	if over {
		return 0, errQuotaExceeded
	}
	return st.CopyFolder(fid, destFID, name, recursive)
}

// ropHardDeleteMessagesAndSubfolders handles RopHardDeleteMessagesAndSubfolders
// ([MS-OXCFOLD] 2.2.1.10 / [MS-OXCROPS] 2.2.4.10). Its request wire and response are
// identical to RopEmptyFolder (WantAsynchronous, WantDeleteAssociated -> a
// PartialCompletion), but besides clearing the folder's messages it ALSO removes the
// folder's subfolders, each with its whole subtree. v1 routes message removal through
// the dumpster (the same soft-delete the existing hard-delete ROPs use, since an
// Exchange hard delete still lands in Recoverable Items); a failure to remove any
// message or subfolder sets PartialCompletion.
func (s *Session) ropHardDeleteMessagesAndSubfolders(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	_ /* wantAsync */, e1 := p.Uint8()
	wantDeleteAssociated, e2 := p.Uint8()
	if e1 != nil || e2 != nil {
		return false
	}
	folder, ok := s.openFolder(out, ropHardDelMsgsAndSubfolders, handles, hindex, hindex)
	if !ok {
		return true
	}
	// Clearing a folder and dropping its subfolders deletes items: it requires
	// DeleteAny on the folder, like RopEmptyFolder.
	if s.denyWrite(out, ropHardDelMsgsAndSubfolders, hindex, folder.store, folder.folderID, mapi.FrightsDeleteAny) {
		return true
	}
	partial, err := s.emptyFolderContents(folder)
	if err != nil {
		writeErr(out, ropHardDelMsgsAndSubfolders, hindex, ecError)
		return true
	}
	if wantDeleteAssociated != 0 && s.emptyAssociatedMessages(folder) {
		partial = 1
	}
	out.Uint8(ropHardDelMsgsAndSubfolders)
	out.Uint8(hindex)
	out.Uint32(ecSuccess)
	out.Uint8(partial) // PartialCompletion
	return true
}

func (s *Session) emptyAssociatedMessages(folder *object) bool {
	ids, err := folder.store.ListAssociatedIDs(folder.folderID)
	if err != nil {
		return true
	}
	partial := false
	for i := range ids {
		if err := folder.store.SoftDeleteObject(ids[i]); err != nil {
			partial = true
		}
	}
	return partial
}

// ropEmptyFolder handles RopEmptyFolder ([MS-OXCFOLD] 2.2.1.5): it clears the folder's
// whole contents. Per the spec the operation spans both messages AND subfolders
// (DEL_MESSAGES | DEL_FOLDERS), so besides routing the folder's messages into the
// Recoverable Items dumpster (soft delete, recoverable until retention) it also removes
// every subfolder with its subtree. A failure to remove any single message or subfolder
// sets PartialCompletion rather than failing the whole ROP. v1 always synchronous.
func (s *Session) ropEmptyFolder(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	_ /* wantAsync */, e1 := p.Uint8()
	wantDeleteAssociated, e2 := p.Uint8()
	if e1 != nil || e2 != nil {
		return false
	}
	folder, ok := s.openFolder(out, ropEmptyFolder, handles, hindex, hindex)
	if !ok {
		return true
	}
	// Emptying a folder deletes its items: it requires DeleteAny on the folder.
	if s.denyWrite(out, ropEmptyFolder, hindex, folder.store, folder.folderID, mapi.FrightsDeleteAny) {
		return true
	}
	// EmptyFolder drops the folder's messages and its subfolders, each subfolder
	// with its whole subtree.
	partial, err := s.emptyFolderContents(folder)
	if err != nil {
		writeErr(out, ropEmptyFolder, hindex, ecError)
		return true
	}
	if wantDeleteAssociated != 0 && s.emptyAssociatedMessages(folder) {
		partial = 1
	}
	out.Uint8(ropEmptyFolder)
	out.Uint8(hindex)
	out.Uint32(ecSuccess)
	out.Uint8(partial) // PartialCompletion
	return true
}

// ropHardDeleteMessages handles RopHardDeleteMessages ([MS-OXCSTOR] 2.2.1.1).
// Under the Recoverable Items model every delete stays recoverable, so it routes
// the messages to the dumpster (soft delete) rather than purging them; a true purge
// happens only via retention or an explicit dumpster purge.
func (s *Session) ropHardDeleteMessages(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	_ /* wantAsync */, e1 := p.Uint8()
	_ /* notifyNonRead */, e2 := p.Uint8()
	mids, e3 := p.Uint64ArrayShort() // MessageIds (EID_ARRAY, a 16-bit count of 8-byte ids)
	if e1 != nil || e2 != nil || e3 != nil {
		return false
	}
	folder, ok := s.openFolder(out, ropHardDeleteMessages, handles, hindex, hindex)
	if !ok {
		return true
	}
	if s.denyFolderDelete(out, ropHardDeleteMessages, hindex, folder.store, folder.folderID) {
		return true
	}
	// The store row is the EID's global-counter value (the same extraction
	// RopMoveCopyMessages uses), not the raw EID.
	var partial uint8
	for _, eid := range mids {
		// #nosec G115 -- a store id crosses SQLite's signed 64-bit column; both widths hold the same bits and the value round-trips exactly
		mid := int64(mapi.EID(eid).GCValue())
		if !inHandleFolder(folder, mid) || !s.canDeleteMessage(folder.store, folder.folderID, mid) {
			partial = 1 // a message of another folder or lacking DeleteOwned is left alone
			continue
		}
		if err := folder.store.SoftDeleteObject(mid); err != nil {
			writeErr(out, ropHardDeleteMessages, hindex, ecError)
			return true
		}
	}
	out.Uint8(ropHardDeleteMessages)
	out.Uint8(hindex)
	out.Uint32(ecSuccess)
	out.Uint8(partial) // PartialCompletion
	return true
}

// ropMoveCopyMessages handles RopMoveCopyMessages ([MS-OXCFOLD] 2.2.1.6): it moves
// or copies messages between folders. Already present in msgops.go; this comment
// marks dispatch recognition of the handler for the folder-ops file grouping.
