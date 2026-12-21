package ews

import (
	"encoding/xml"
	"errors"
	"net/http"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxews"
	"hermex/internal/publicfolder"
)

// --- CreateFolder ---

type createFolderRequest struct {
	ParentFolderID folderRefs `xml:"ParentFolderId"`
	Folders        struct {
		Folders []newFolderXML `xml:",any"`
	} `xml:"Folders"`
}

// newFolderXML is one folder a CreateFolder names. Its element name is its kind:
// a t:SearchFolder is created as a search folder over its SearchParameters, and
// a calendar, contacts or tasks folder holds that kind of item.
type newFolderXML struct {
	XMLName          xml.Name
	FolderClass      string               `xml:"FolderClass"`
	DisplayName      string               `xml:"DisplayName"`
	SearchParameters *searchParametersXML `xml:"SearchParameters"`
}

// elementClasses are the container classes the typed folder elements create a
// folder with when the request names none.
var elementClasses = map[string]string{
	"Folder":         mapi.ContainerClassNote,
	"CalendarFolder": mapi.ContainerClassAppointment,
	"ContactsFolder": mapi.ContainerClassContact,
	"TasksFolder":    mapi.ContainerClassTask,
}

// class is the container class the folder is created with: the one the request
// names, else the one its element stands for. ok is false for an element that
// is no folder kind.
func (f newFolderXML) class() (string, bool) {
	class, ok := elementClasses[f.XMLName.Local]
	if f.FolderClass != "" {
		class = f.FolderClass
	}
	return class, ok
}

// searchParametersXML is a search folder's t:SearchParameters: what it searches
// for, the folders it looks in, and whether it looks in their subfolders too.
type searchParametersXML struct {
	Traversal     string             `xml:"Traversal,attr"`
	Restriction   *oxews.Restriction `xml:"Restriction"`
	BaseFolderIDs *folderRefs        `xml:"BaseFolderIds"`
}

type createFolderResponse struct {
	XMLName  xml.Name                `xml:"http://schemas.microsoft.com/exchange/services/2006/messages CreateFolderResponse"`
	Messages []folderResponseMessage `xml:"ResponseMessages>CreateFolderResponseMessage"`
}

func validateCreateFolderTarget(refs folderRefs, caller string) (folderTarget, string) {
	targets := resolveTargets(refs)
	if len(targets) == 0 {
		return folderTarget{}, "ErrorInvalidRequest"
	}
	if !targets[0].ok {
		return folderTarget{}, targets[0].code
	}
	if targets[0].archOwner != "" && !sameCaller(targets[0].archOwner, caller) {
		return folderTarget{}, "ErrorAccessDenied"
	}
	return targets[0], ""
}

// handleCreateFolder answers CreateFolder: it creates each requested folder under
// the parent (the IPM subtree root maps to a top-level folder).
func (s *Server) handleCreateFolder(w http.ResponseWriter, inner []byte, sess *session) {
	var req createFolderRequest
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "CreateFolder: invalid request", err)
		return
	}
	target, code := validateCreateFolderTarget(req.ParentFolderID, sess.user)
	if code != "" {
		writeResponse(w, createFolderResponse{Messages: []folderResponseMessage{folderError(code)}})
		return
	}
	if target.mailbox == publicMailboxToken {
		s.handleCreatePublicFolder(w, sess, target, req.Folders.Folders)
		return
	}
	parentFID := target.fid
	var parent *int64
	if parentFID != mapi.PrivateFIDIPMSubtree && parentFID != mapi.PrivateFIDRoot {
		p := parentFID
		parent = &p
	}
	cache := s.newStoreCache()
	defer cache.closeAll()
	st, _, isOwn, openCode := cache.openTarget(sess, target)
	if openCode != "" {
		writeResponse(w, createFolderResponse{Messages: []folderResponseMessage{folderError(openCode)}})
		return
	}
	if !isOwn {
		writeResponse(w, createFolderResponse{Messages: []folderResponseMessage{folderError("ErrorAccessDenied")}})
		return
	}
	idMailbox := delegatedMailbox(target, isOwn)

	var msgs []folderResponseMessage
	for _, f := range req.Folders.Folders {
		msgs = append(msgs, createOneFolder(st, parentFID, parent, idMailbox, f))
	}
	writeResponse(w, createFolderResponse{Messages: msgs})
}

func (s *Server) handleCreatePublicFolder(w http.ResponseWriter, sess *session, target folderTarget, folders []newFolderXML) {
	if s.Pub == nil {
		writeResponse(w, createFolderResponse{Messages: []folderResponseMessage{folderError("ErrorFolderNotFound")}})
		return
	}
	if target.fid == int64(mapi.PublicFIDIPMSubtree) || target.fid == int64(mapi.PublicFIDRoot) {
		writeResponse(w, createFolderResponse{Messages: []folderResponseMessage{folderError("ErrorAccessDenied")}})
		return
	}
	msgs := make([]folderResponseMessage, 0, len(folders))
	for _, f := range folders {
		msgs = append(msgs, s.createOnePublicFolder(sess.user, target.fid, f))
	}
	writeResponse(w, createFolderResponse{Messages: msgs})
}

func (s *Server) createOnePublicFolder(caller string, parentFID int64, f newFolderXML) folderResponseMessage {
	if f.DisplayName == "" {
		return folderError("ErrorInvalidRequest")
	}
	class, ok := f.class()
	if !ok {
		return folderError("ErrorInvalidRequest")
	}
	fid, err := s.Pub.CreateSubfolderForCaller(caller, parentFID, f.DisplayName)
	switch {
	case err == nil:
		return createdFolder(oxews.FolderInput{
			FolderID: fid, ParentID: &parentFID, DisplayName: f.DisplayName, Class: class, Mailbox: publicMailboxToken,
		})
	case errors.Is(err, publicfolder.ErrAccessDenied):
		return folderError("ErrorAccessDenied")
	case errors.Is(err, objectstore.ErrFolderExists):
		return folderError("ErrorFolderExists")
	case errors.Is(err, objectstore.ErrNotProvisioned), errors.Is(err, objectstore.ErrNotFound):
		return folderError("ErrorFolderNotFound")
	default:
		return folderError("ErrorInternalServerError")
	}
}

// createOneFolder creates one requested folder under the parent. parent is nil
// for a top-level folder.
func createOneFolder(st *objectstore.Store, parentFID int64, parent *int64, idMailbox string, f newFolderXML) folderResponseMessage {
	if f.DisplayName == "" {
		return folderError("ErrorInvalidRequest")
	}
	if f.XMLName.Local == "SearchFolder" {
		return createSearchFolder(st, parentFID, f)
	}
	class, ok := f.class()
	if !ok {
		return folderError("ErrorInvalidRequest")
	}
	fid, err := st.CreateFolder(parent, f.DisplayName)
	if errors.Is(err, objectstore.ErrFolderExists) {
		return folderError("ErrorFolderExists")
	}
	if err != nil {
		return folderError("ErrorInternalServerError")
	}
	// CreateFolder makes a mail folder; give any other kind its class.
	if class != mapi.ContainerClassNote {
		err = st.SetFolderProperties(fid, mapi.PropertyValues{{Tag: mapi.PrContainerClass, Value: class}})
	}
	if err != nil {
		return folderError("ErrorInternalServerError")
	}
	return createdFolder(oxews.FolderInput{FolderID: fid, ParentID: &parentFID, DisplayName: f.DisplayName, Class: class, Mailbox: idMailbox})
}

// createSearchFolder creates a search folder and gives it the criteria its
// SearchParameters name. A folder whose criteria are refused is removed, so a
// failed request leaves no empty search folder behind.
func createSearchFolder(st *objectstore.Store, parentFID int64, f newFolderXML) folderResponseMessage {
	var criteria *objectstore.SearchCriteria
	if f.SearchParameters != nil {
		c, code := searchCriteria(st, *f.SearchParameters)
		if code != "" {
			return folderError(code)
		}
		criteria = &c
	}
	fid, err := st.CreateSearchFolder(parentFID, f.DisplayName)
	if err != nil {
		return folderError("ErrorInternalServerError")
	}
	if criteria != nil {
		if err := st.SetSearchCriteria(fid, *criteria); err != nil {
			if derr := st.DeleteFolder(fid); derr != nil {
				return folderError("ErrorInternalServerError")
			}
			return folderError(searchCriteriaCode(err))
		}
		if err := st.SyncSearchFolderDefinition(fid); err != nil {
			return folderError("ErrorInternalServerError")
		}
	}
	return createdFolder(oxews.FolderInput{FolderID: fid, DisplayName: f.DisplayName, Search: true})
}

// searchCriteria reads SearchParameters into store search criteria: a running
// search over the base folders, recursive for a Deep traversal.
func searchCriteria(st *objectstore.Store, p searchParametersXML) (objectstore.SearchCriteria, string) {
	if p.Restriction == nil {
		return objectstore.SearchCriteria{}, codeInvalidRestriction
	}
	r, code := restrictionReader{st: st}.read(p.Restriction)
	if code != "" {
		return objectstore.SearchCriteria{}, code
	}
	scope, code := searchScope(p.BaseFolderIDs)
	if code != "" {
		return objectstore.SearchCriteria{}, code
	}
	flags := uint32(mapi.SearchRestart | mapi.SearchShallow)
	switch p.Traversal {
	case "", "Shallow":
	case "Deep":
		flags = mapi.SearchRestart | mapi.SearchRecursive
	default:
		return objectstore.SearchCriteria{}, "ErrorInvalidRequest"
	}
	return objectstore.SearchCriteria{Restriction: r, Scope: scope, Flags: flags}, ""
}

// searchScope resolves the base folders a search looks in. They must be folders
// of the caller's own mailbox, since a search folder evaluates in the mailbox
// that holds it.
func searchScope(refs *folderRefs) ([]int64, string) {
	if refs == nil {
		return nil, "ErrorInvalidRequest"
	}
	targets := resolveTargets(*refs)
	if len(targets) == 0 {
		return nil, "ErrorInvalidRequest"
	}
	scope := make([]int64, 0, len(targets))
	for _, t := range targets {
		if !t.ok {
			return nil, t.code
		}
		if t.mailbox != "" || t.public {
			return nil, "ErrorInvalidOperation"
		}
		scope = append(scope, t.fid)
	}
	return scope, ""
}

// createdFolder is the response to a folder created as asked.
func createdFolder(in oxews.FolderInput) folderResponseMessage {
	elem := oxews.BuildFolder(in)
	return folderResponseMessage{
		ResponseClass: "Success", ResponseCode: "NoError",
		Folders: &foldersWrap{Folders: []oxews.Folder{elem}},
	}
}

// searchCriteriaCode is the response code a refused set of criteria answers.
func searchCriteriaCode(err error) string {
	if errors.Is(err, objectstore.ErrSearchScope) {
		return "ErrorInvalidOperation"
	}
	return "ErrorInternalServerError"
}

// --- DeleteFolder ---

type deleteFolderRequest struct {
	DeleteType string `xml:"DeleteType,attr"`
	FolderIDs  struct {
		Folders []refID `xml:"FolderId"`
	} `xml:"FolderIds"`
}

type deleteFolderResponse struct {
	XMLName  xml.Name                `xml:"http://schemas.microsoft.com/exchange/services/2006/messages DeleteFolderResponse"`
	Messages []folderResponseMessage `xml:"ResponseMessages>DeleteFolderResponseMessage"`
}

// handleDeleteFolder answers DeleteFolder: it deletes user folders (cascading);
// built-in folders are protected (only ids at or above the unassigned range are
// deletable, matching the webmail folder-management guard).
func (s *Server) handleDeleteFolder(w http.ResponseWriter, inner []byte, sess *session) {
	var req deleteFolderRequest
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "DeleteFolder: invalid request", err)
		return
	}
	cache := s.newStoreCache()
	defer cache.closeAll()

	var msgs []folderResponseMessage
	for _, ref := range req.FolderIDs.Folders {
		msgs = append(msgs, deleteOneFolder(cache, sess, ref))
	}
	writeResponse(w, deleteFolderResponse{Messages: msgs})
}

func checkDeleteFolderAccess(st *objectstore.Store, sess *session, mb string, isOwn bool, fid int64) string {
	if isOwn {
		if fid < mapi.PrivateFIDUnassignedStart {
			return "ErrorDeleteDistinguishedFolder"
		}
		return ""
	}
	if mb != publicMailboxToken {
		return "ErrorAccessDenied"
	}
	if fid < int64(mapi.PublicFIDUnassignedStart) {
		return "ErrorDeleteDistinguishedFolder"
	}
	rights, rErr := st.ResolvePermission(fid, sess.user)
	if rErr != nil || rights&mapi.FrightsOwner == 0 {
		return "ErrorAccessDenied"
	}
	return ""
}

func deleteOneFolder(cache *storeCache, sess *session, ref refID) folderResponseMessage {
	fid, mb, err := oxews.DecodeFolderID(ref.ID)
	if err != nil {
		return folderError("ErrorInvalidRequest")
	}
	st, _, isOwn, code := cache.open(sess, mb)
	if code == codePublicAbsent {
		return folderError("ErrorFolderNotFound")
	}
	if code != "" {
		return folderError(code)
	}
	if accessErr := checkDeleteFolderAccess(st, sess, mb, isOwn, fid); accessErr != "" {
		return folderError(accessErr)
	}
	if isSearch, sErr := st.IsSearchFolder(fid); sErr == nil && isSearch {
		if dErr := st.DeleteSearchFolderDefinition(fid); dErr != nil {
			return folderError("ErrorInternalServerError")
		}
	}
	if err := st.DeleteFolder(fid); err != nil {
		return folderError("ErrorItemNotFound")
	}
	return folderResponseMessage{ResponseClass: "Success", ResponseCode: "NoError"}
}

// --- UpdateFolder ---

type updateFolderRequest struct {
	FolderChanges struct {
		Changes []folderChange `xml:"FolderChange"`
	} `xml:"FolderChanges"`
}

// folderChange targets one folder (by FolderId or DistinguishedFolderId, via the
// embedded folderRefs) with a set of field updates.
type folderChange struct {
	folderRefs
	Updates struct {
		Sets    []setFolderField    `xml:"SetFolderField"`
		Deletes []deleteFolderField `xml:"DeleteFolderField"`
	} `xml:"Updates"`
}

type deleteFolderField struct {
	FieldURI struct {
		URI string `xml:"FieldURI,attr"`
	} `xml:"FieldURI"`
}

// setFolderField carries a FieldURI and the new value inside a <Folder>. v1
// applies folder:DisplayName (a rename) and folder:PermissionSet (an access-control
// replace); other fields are accepted but not applied, matching the reference's
// silent drop of unmapped fields.
type setFolderField struct {
	FieldURI struct {
		URI string `xml:"FieldURI,attr"`
	} `xml:"FieldURI"`
	// Folder is the folder element carrying the new value, whichever kind it is
	// (a calendar's permissions arrive in a t:CalendarFolder).
	Folder struct {
		DisplayName   *string                 `xml:"DisplayName"`
		PermissionSet *oxews.PermissionSet    `xml:"PermissionSet"`
		PolicyTag     *oxews.RetentionTagType `xml:"PolicyTag"`
		ArchiveTag    *oxews.RetentionTagType `xml:"ArchiveTag"`
	} `xml:",any"`
}

type updateFolderResponse struct {
	XMLName  xml.Name                `xml:"http://schemas.microsoft.com/exchange/services/2006/messages UpdateFolderResponse"`
	Messages []folderResponseMessage `xml:"ResponseMessages>UpdateFolderResponseMessage"`
}

// handleUpdateFolder answers UpdateFolder: it applies a folder:DisplayName
// SetFolderField as an in-place rename and a folder:PermissionSet SetFolderField as
// a full access-control replace. A well-known (distinguished) folder's name is
// fixed, renaming it would desync the IMAP well-known projection, so a rename of
// one is refused; a permission change on one is allowed (sharing a well-known
// folder is legitimate and does not touch the name projection). Other updatable
// fields are accepted as a no-op success, as the reference silently drops fields it
// has no converter for.
func (s *Server) handleUpdateFolder(w http.ResponseWriter, inner []byte, sess *session) {
	var req updateFolderRequest
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "UpdateFolder: invalid request", err)
		return
	}
	cache := s.newStoreCache()
	defer cache.closeAll()

	var msgs []folderResponseMessage
	for _, ch := range req.FolderChanges.Changes {
		msgs = append(msgs, s.updateOneFolder(cache, sess, ch))
	}
	writeResponse(w, updateFolderResponse{Messages: msgs})
}

// updateOneFolder applies one folder change: a rename, a permission set, or both.
func (s *Server) updateOneFolder(cache *storeCache, sess *session, ch folderChange) folderResponseMessage {
	targets := resolveTargets(ch.folderRefs)
	if len(targets) != 1 {
		return folderError("ErrorInvalidRequest")
	}
	if !targets[0].ok {
		return folderError(targets[0].code)
	}
	st, isPublic, code := openFolderForUpdate(cache, sess, targets[0])
	if code != "" {
		return folderError(code)
	}
	fid := targets[0].fid
	newName, permSet := folderUpdates(ch)
	if msg, ok := applyPublicOrOwnRename(st, fid, isPublic, newName); !ok {
		return msg
	}
	if err := syncRenamedSearchFolder(st, fid, isPublic, newName); err != nil {
		return folderError("ErrorInternalServerError")
	}
	if permSet != nil {
		if msg, ok := s.applyPermissionSet(st, sess.user, fid, isPublic, permSet); !ok {
			return msg
		}
	}
	if msg, ok := s.applyFolderRetentionChange(st, sess.user, fid, ch); !ok {
		return msg
	}
	return folderOKFor(fid, targets[0].mailbox)
}

func syncRenamedSearchFolder(st *objectstore.Store, fid int64, isPublic bool, newName string) error {
	if newName == "" || isPublic {
		return nil
	}
	isSearch, err := st.IsSearchFolder(fid)
	if err != nil || !isSearch {
		return nil
	}
	return st.SyncSearchFolderDefinition(fid)
}

func openFolderForUpdate(cache *storeCache, sess *session, target folderTarget) (*objectstore.Store, bool, string) {
	st, _, isOwn, code := cache.openTarget(sess, target)
	if code == codePublicAbsent {
		return nil, false, "ErrorFolderNotFound"
	}
	if code != "" {
		return nil, false, code
	}
	isPublic := target.mailbox == publicMailboxToken
	if !isOwn {
		if !isPublic {
			return nil, false, "ErrorAccessDenied"
		}
		rights, err := st.ResolvePermission(target.fid, sess.user)
		if err != nil || rights&mapi.FrightsOwner == 0 {
			return nil, false, "ErrorAccessDenied"
		}
	}
	return st, isPublic, ""
}

func applyPublicOrOwnRename(st *objectstore.Store, fid int64, isPublic bool, newName string) (folderResponseMessage, bool) {
	if newName == "" {
		return folderResponseMessage{}, true
	}
	minFID := int64(mapi.PrivateFIDUnassignedStart)
	if isPublic {
		minFID = int64(mapi.PublicFIDUnassignedStart)
	}
	if fid < minFID {
		return folderError("ErrorAccessDenied"), false
	}
	return applyFolderRename(st, fid, newName)
}

// folderUpdates reads the two updates UpdateFolder honors out of a change's
// SetFolderField list.
func folderUpdates(ch folderChange) (newName string, permSet *oxews.PermissionSet) {
	for _, set := range ch.Updates.Sets {
		switch set.FieldURI.URI {
		case "folder:DisplayName":
			if set.Folder.DisplayName != nil {
				newName = *set.Folder.DisplayName
			}
		case "folder:PermissionSet":
			if set.Folder.PermissionSet != nil {
				permSet = set.Folder.PermissionSet
			}
		}
	}
	return newName, permSet
}

// applyFolderRename renames the folder, mapping store errors to response codes. It
// returns ok=true on success (with an empty message the caller ignores) and
// ok=false with the error message to emit.
func applyFolderRename(st *objectstore.Store, fid int64, newName string) (folderResponseMessage, bool) {
	switch err := st.SetFolderName(fid, newName); {
	case err == nil:
		return folderResponseMessage{}, true
	case errors.Is(err, objectstore.ErrFolderExists):
		return folderError("ErrorFolderExists"), false
	case errors.Is(err, objectstore.ErrNotFound):
		return folderError("ErrorFolderNotFound"), false
	default:
		return folderError("ErrorFolderSave"), false
	}
}

// applyPermissionSet replaces a folder's whole permission table with the wire
// PermissionSet, MS-OXWSFOLD UpdateFolder is a full ACL replace, not a diff. Each
// member's rights are masked to the client-sendable set and normalized as the store
// contract requires. A real member whose address does not resolve in the directory
// is skipped (matching the ROP permission path); because this is a full replace,
// skipping silently drops that member from the new ACL.
//
// A CalendarPermissionSet states each member's free/busy access, so its rights
// are stored as stated; a PermissionSet does not, so the free/busy access the
// member's read rights imply is filled in.
func (s *Server) applyPermissionSet(st *objectstore.Store, owner string, fid int64, isPublic bool, set *oxews.PermissionSet) (folderResponseMessage, bool) {
	members, statesFreeBusy := set.Permissions, false
	if len(set.CalendarPermissions) > 0 {
		members, statesFreeBusy = set.CalendarPermissions, true
	}
	changes := make([]objectstore.PermissionChange, 0, len(members))
	hasOwner := false
	for _, p := range members {
		memberID, username, ok := s.resolvePermissionUser(owner, p.UserID)
		if !ok {
			continue
		}
		rights := mapi.NormalizeRights(oxews.PermissionRights(p)&mapi.RightsMaxROP, !statesFreeBusy)
		if rights&mapi.FrightsOwner != 0 && memberID != mapi.MemberIDDefault && memberID != mapi.MemberIDAnonymous {
			hasOwner = true
		}
		changes = append(changes, objectstore.PermissionChange{
			Op: objectstore.PermAdd, MemberID: memberID, Username: username, Rights: rights,
		})
	}
	if isPublic && !hasOwner {
		return folderError("ErrorAccessDenied"), false
	}
	if err := st.ModifyPermissions(fid, true, changes); err != nil {
		return folderError("ErrorFolderSave"), false
	}
	return folderResponseMessage{}, true
}

// resolvePermissionUser maps a wire UserId to a store permission member: a
// DistinguishedUser is the always-present Default (id 0) or Anonymous (id -1)
// member; a real member is keyed by its PrimarySmtpAddress, confirmed to exist in
// the directory. An unresolvable or identity-less entry yields ok=false so the
// caller skips it rather than faulting.
func (s *Server) resolvePermissionUser(owner string, u oxews.UserID) (memberID int64, username string, ok bool) {
	switch u.DistinguishedUser {
	case "Default":
		return mapi.MemberIDDefault, "", true
	case "Anonymous":
		return mapi.MemberIDAnonymous, "", true
	}
	smtp := u.PrimarySmtpAddress
	if smtp == "" {
		return 0, "", false
	}
	if s.accounts != nil {
		if _, ok := s.accounts.Resolve(smtp); !ok {
			return 0, "", false
		}
		// A grant opens the mailbox to its member, which the mailbox surfaces keep
		// inside the organization, so a member of another organization is skipped.
		if reach, err := directory.MayReach(s.accounts, owner, smtp); err != nil || !reach {
			return 0, "", false
		}
	}
	return 0, smtp, true
}

// --- MoveFolder / CopyFolder ---

// moveCopyFolderRequest is the shared shape of MoveFolder and CopyFolder: a single
// destination parent plus the folders to move or copy into it.
type moveCopyFolderRequest struct {
	ToFolderID folderRefs `xml:"ToFolderId"`
	FolderIDs  folderRefs `xml:"FolderIds"`
}

type moveFolderResponse struct {
	XMLName  xml.Name                `xml:"http://schemas.microsoft.com/exchange/services/2006/messages MoveFolderResponse"`
	Messages []folderResponseMessage `xml:"ResponseMessages>MoveFolderResponseMessage"`
}

type copyFolderResponse struct {
	XMLName  xml.Name                `xml:"http://schemas.microsoft.com/exchange/services/2006/messages CopyFolderResponse"`
	Messages []folderResponseMessage `xml:"ResponseMessages>CopyFolderResponseMessage"`
}

// handleMoveFolder reparents each folder under the destination, keeping its id.
func (s *Server) handleMoveFolder(w http.ResponseWriter, inner []byte, sess *session) {
	s.moveCopyFolders(w, inner, sess, false)
}

// handleCopyFolder copies each folder (recursively, with its contents) under the
// destination, returning the copy's new id.
func (s *Server) handleCopyFolder(w http.ResponseWriter, inner []byte, sess *session) {
	s.moveCopyFolders(w, inner, sess, true)
}

// moveCopyFolders is the shared MoveFolder/CopyFolder body. A move keeps the
// folder name and id and refuses a distinguished source (reparenting a well-known
// folder corrupts the hierarchy); a copy is recursive and assigns a new id, and a
// distinguished source is allowed (copying the Inbox into a user folder is
// legitimate). Both refuse a name already present in the destination
// (ErrorFolderExists) and report a cycle (a folder into its own subtree) as
// ErrorMoveCopyFailed.
func (s *Server) moveCopyFolders(w http.ResponseWriter, inner []byte, sess *session, copy bool) {
	var req moveCopyFolderRequest
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "MoveCopyFolder: invalid request", err)
		return
	}
	dest, code := moveCopyFolderDest(req.ToFolderID)
	if code != "" {
		writeResponse(w, moveCopyResponse(copy, []folderResponseMessage{folderError(code)}))
		return
	}

	st, err := objectstore.OpenExisting(sess.mailbox)
	if err != nil {
		s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
		return
	}
	defer closeStore(st)

	var msgs []folderResponseMessage
	for _, src := range resolveTargets(req.FolderIDs) {
		msgs = append(msgs, moveCopyOneFolder(st, src, dest, copy))
	}
	writeResponse(w, moveCopyResponse(copy, msgs))
}

// moveCopyFolderDest resolves the single destination folder a MoveFolder or
// CopyFolder names, reporting the response code refusing a malformed request.
func moveCopyFolderDest(refs folderRefs) (int64, string) {
	dests := resolveTargets(refs)
	if len(dests) != 1 || !dests[0].ok {
		if len(dests) == 1 && dests[0].code != "" {
			return 0, dests[0].code
		}
		return 0, "ErrorInvalidRequest"
	}
	return dests[0].fid, ""
}

// moveCopyOneFolder moves or copies one folder into the destination.
func moveCopyOneFolder(st *objectstore.Store, src folderTarget, dest int64, copy bool) folderResponseMessage {
	if !src.ok {
		return folderError(src.code)
	}
	fid := src.fid
	if !copy && fid < mapi.PrivateFIDUnassignedStart {
		return folderError("ErrorMoveDistinguishedFolder")
	}
	props, err := st.GetFolderProperties(fid, mapi.PrDisplayName)
	if err != nil {
		return folderError("ErrorFolderNotFound")
	}
	name, _ := props.Get(mapi.PrDisplayName)
	folderName, _ := name.(string)
	if code := checkFolderNameFree(st, dest, folderName, fid, copy); code != "" {
		return folderError(code)
	}
	if copy {
		if code := quotaCode(st); code != "" {
			return folderError(code)
		}
		newID, err := st.CopyFolder(fid, dest, folderName, true)
		return moveCopyResult(newID, err)
	}
	return moveCopyResult(fid, st.RenameFolder(fid, &dest, folderName))
}

// checkFolderNameFree rejects a destination name collision. A move excludes the
// folder itself (moving it to where it already sits is a no-op, not a collision);
// a copy does not (a copy beside an identically named sibling is a real clash).
func checkFolderNameFree(st *objectstore.Store, dest int64, folderName string, fid int64, copy bool) string {
	var parent *int64
	if dest != mapi.PrivateFIDIPMSubtree && dest != mapi.PrivateFIDRoot {
		parent = &dest
	}
	existing, ok, err := st.FolderByName(parent, folderName)
	if err != nil {
		return "ErrorFolderNotFound"
	}
	if ok && (copy || existing != fid) {
		return "ErrorFolderExists"
	}
	return ""
}

// moveCopyResult maps a move/copy store outcome to a response message carrying the
// resulting folder id on success.
func moveCopyResult(fid int64, err error) folderResponseMessage {
	switch {
	case err == nil:
		return folderOK(fid)
	case errors.Is(err, objectstore.ErrFolderCycle):
		return folderError("ErrorMoveCopyFailed")
	case errors.Is(err, objectstore.ErrFolderExists):
		return folderError("ErrorFolderExists")
	case errors.Is(err, objectstore.ErrNotFound):
		return folderError("ErrorFolderNotFound")
	default:
		return folderError("ErrorMoveCopyFailed")
	}
}

// moveCopyResponse wraps the response messages in the MoveFolder or CopyFolder
// response envelope.
func moveCopyResponse(copy bool, msgs []folderResponseMessage) any {
	if copy {
		return copyFolderResponse{Messages: msgs}
	}
	return moveFolderResponse{Messages: msgs}
}

// folderError builds an error folder response message.
func folderError(code string) folderResponseMessage {
	return folderResponseMessage{ResponseClass: "Error", ResponseCode: code}
}

// folderOK builds a success folder response message carrying the folder's id.
func folderOK(fid int64) folderResponseMessage {
	return folderOKFor(fid, "")
}

func folderOKFor(fid int64, mailbox string) folderResponseMessage {
	return folderResponseMessage{
		ResponseClass: "Success", ResponseCode: "NoError",
		Folders: &foldersWrap{Folders: []oxews.Folder{oxews.BuildFolder(oxews.FolderInput{FolderID: fid, Mailbox: mailbox})}},
	}
}
