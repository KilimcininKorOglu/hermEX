package ews

import (
	"context"
	"encoding/xml"
	"errors"
	"net/http"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxews"
	"hermex/internal/podbridge"
)

// --- request types (namespace-agnostic: tags carry only the local name, so any
// namespace/prefix a client uses matches) ---

type folderRefs struct {
	Distinguished []refID `xml:"DistinguishedFolderId"`
	Folders       []refID `xml:"FolderId"`
}

type refID struct {
	ID        string `xml:"Id,attr"`
	ChangeKey string `xml:"ChangeKey,attr"`
	// Mailbox names another mailbox to target the folder in (MS-OXWSCDATA
	// DistinguishedFolderId/Mailbox). Absent for the caller's own mailbox.
	Mailbox *delegateMailbox `xml:"Mailbox"`
}

type getFolderRequest struct {
	FolderShape folderShape `xml:"FolderShape"`
	FolderIDs   folderRefs  `xml:"FolderIds"`
}

// folderShape carries the requested BaseShape and the AdditionalProperties FieldURI
// list. v1 reads it only to detect a folder:PermissionSet request, the base shape
// is otherwise always served as the same folder subset.
type folderShape struct {
	BaseShape            string `xml:"BaseShape"`
	AdditionalProperties struct {
		FieldURIs []struct {
			URI string `xml:"FieldURI,attr"`
		} `xml:"FieldURI"`
	} `xml:"AdditionalProperties"`
}

// wantsPermissionSet reports whether the shape's AdditionalProperties requested
// folder:PermissionSet. Permissions are returned only when explicitly asked for,
// never in the Default or AllProperties base shape.
func (sh folderShape) wantsPermissionSet() bool {
	for _, fu := range sh.AdditionalProperties.FieldURIs {
		if fu.URI == "folder:PermissionSet" {
			return true
		}
	}
	return false
}

// wantsSearchParameters reports whether the shape asked for a search folder's
// SearchParameters: by the AllProperties base shape, or by name.
func (sh folderShape) wantsSearchParameters() bool {
	if sh.BaseShape == "AllProperties" {
		return true
	}
	for _, fu := range sh.AdditionalProperties.FieldURIs {
		if fu.URI == "folder:SearchParameters" {
			return true
		}
	}
	return false
}

type findFolderRequest struct {
	Traversal       string             `xml:"Traversal,attr"`
	Restriction     *oxews.Restriction `xml:"Restriction"`
	ParentFolderIDs folderRefs         `xml:"ParentFolderIds"`
}

type syncFolderHierarchyRequest struct {
	SyncState string `xml:"SyncState"`
}

// --- response types (the top element declares the messages namespace; children
// inherit it as the default; t:Folder/t:FolderId carry the types namespace) ---

type getFolderResponse struct {
	XMLName  xml.Name                `xml:"http://schemas.microsoft.com/exchange/services/2006/messages GetFolderResponse"`
	Messages []folderResponseMessage `xml:"ResponseMessages>GetFolderResponseMessage"`
}

type findFolderResponse struct {
	XMLName  xml.Name                    `xml:"http://schemas.microsoft.com/exchange/services/2006/messages FindFolderResponse"`
	Messages []findFolderResponseMessage `xml:"ResponseMessages>FindFolderResponseMessage"`
}

type syncFolderHierarchyResponse struct {
	XMLName  xml.Name                       `xml:"http://schemas.microsoft.com/exchange/services/2006/messages SyncFolderHierarchyResponse"`
	Messages []syncHierarchyResponseMessage `xml:"ResponseMessages>SyncFolderHierarchyResponseMessage"`
}

type folderResponseMessage struct {
	ResponseClass string       `xml:"ResponseClass,attr"`
	ResponseCode  string       `xml:"ResponseCode"`
	Folders       *foldersWrap `xml:"Folders,omitempty"`
}

type findFolderResponseMessage struct {
	ResponseClass string          `xml:"ResponseClass,attr"`
	ResponseCode  string          `xml:"ResponseCode"`
	RootFolder    *findRootFolder `xml:"RootFolder,omitempty"`
}

type syncHierarchyResponseMessage struct {
	ResponseClass             string           `xml:"ResponseClass,attr"`
	ResponseCode              string           `xml:"ResponseCode"`
	SyncState                 string           `xml:"SyncState"`
	IncludesLastFolderInRange bool             `xml:"IncludesLastFolderInRange"`
	Changes                   hierarchyChanges `xml:"Changes"`
}

// foldersWrap holds a <Folders> list; each child is an oxews.Folder carrying its
// own types-namespace element name.
type foldersWrap struct {
	Folders []oxews.Folder
}

type findRootFolder struct {
	TotalItemsInView        int  `xml:"TotalItemsInView,attr"`
	IncludesLastItemInRange bool `xml:"IncludesLastItemInRange,attr"`
	// In Find* responses the collection under m:RootFolder is in the types
	// namespace (t:Folders), unlike the messages-namespace m:Folders of GetFolder.
	Folders foldersWrap `xml:"http://schemas.microsoft.com/exchange/services/2006/types Folders"`
}

// hierarchyChanges is the m:Changes wrapper (messages namespace, inherited); the
// individual change elements are in the types namespace (t:Create/t:Delete),
// which is how clients key the change type.
type hierarchyChanges struct {
	Create []createFolderChange `xml:"http://schemas.microsoft.com/exchange/services/2006/types Create"`
	Delete []deleteFolderChange `xml:"http://schemas.microsoft.com/exchange/services/2006/types Delete"`
}

type createFolderChange struct {
	Folder oxews.Folder
}

type deleteFolderChange struct {
	FolderID oxews.FolderID `xml:"http://schemas.microsoft.com/exchange/services/2006/types FolderId"`
}

// --- handlers ---

// handleGetFolder answers GetFolder: each requested folder (distinguished id or
// opaque id) yields a folder element or a per-folder error response message.
func (s *Server) handleGetFolder(w http.ResponseWriter, inner []byte, sess *session) {
	var req getFolderRequest
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "GetFolder: invalid request", err)
		return
	}
	cache := s.newStoreCache()
	defer cache.closeAll()
	var msgs []folderResponseMessage
	for _, tgt := range resolveTargets(req.FolderIDs) {
		msgs = append(msgs, s.getOneFolder(cache, sess, tgt, req.FolderShape))
	}
	writeResponse(w, getFolderResponse{Messages: msgs})
}

// getOneFolder renders one requested folder.
func (s *Server) getOneFolder(cache *storeCache, sess *session, tgt folderTarget, shape folderShape) folderResponseMessage {
	if !tgt.ok {
		return folderErr(tgt.code)
	}
	if tgt.public {
		// The public folders root carries no grant of its own (its children do),
		// so it cannot go through the per-folder visibility gate below, it is a
		// distinguished, always-present container rendered synthetically.
		return s.getPublicRoot(cache, sess)
	}
	st, all, isOwn, code := cache.openTarget(sess, tgt)
	if code == codePublicAbsent {
		code = "ErrorFolderNotFound" // a public folder whose domain store is gone
	}
	if code != "" {
		return folderErr(code)
	}
	// A delegated (non-own) mailbox is gated per folder: the caller must hold at
	// least visibility on the folder, the same right the ROP enforcement path uses.
	if !isOwn {
		if code := folderVisibleAccess(st, tgt.fid, sess.user); code != "" {
			return folderErr(code)
		}
	}
	return renderFolderElement(st, tgt.fid, all, delegatedMailbox(tgt, isOwn), shape)
}

// renderFolderElement builds one folder's response element, with the optional
// parts the request's shape asked for.
func renderFolderElement(st *objectstore.Store, fid int64, all []objectstore.FolderInfo,
	idMailbox string, shape folderShape) folderResponseMessage {
	f, code, err := folderElement(st, fid, folderIndex(all), all, idMailbox)
	switch {
	case err != nil:
		return folderErr("ErrorInternalServerError")
	case code != "":
		return folderErr(code)
	}
	if err := addShapedParts(st, fid, &f, idMailbox, shape); err != nil {
		return folderErr("ErrorInternalServerError")
	}
	return folderResponseMessage{
		ResponseClass: "Success", ResponseCode: "NoError",
		Folders: &foldersWrap{Folders: []oxews.Folder{f}},
	}
}

// addShapedParts adds the parts of a folder element a shape returns only when
// asked: the permission set, retention tags, and a search folder's search parameters.
func addShapedParts(st *objectstore.Store, fid int64, f *oxews.Folder, idMailbox string, shape folderShape) error {
	if err := addFolderRetentionTags(st, fid, f, shape); err != nil {
		return err
	}
	if shape.wantsPermissionSet() {
		ps, err := folderPermissionSet(st, fid, f.XMLName.Local == "CalendarFolder")
		if err != nil {
			return err
		}
		f.PermissionSet = ps
	}
	if !shape.wantsSearchParameters() || f.XMLName.Local != "SearchFolder" {
		return nil
	}
	sp, err := searchParameters(st, fid, idMailbox)
	if errors.Is(err, errInexpressible) {
		// Criteria EWS cannot state (Outlook builds such) are left out rather
		// than written as a different search.
		return nil
	}
	f.SearchParameters = sp
	return err
}

func (sh folderShape) wantsFieldURI(uri string) bool {
	if sh.BaseShape == "AllProperties" {
		return true
	}
	for _, fu := range sh.AdditionalProperties.FieldURIs {
		if fu.URI == uri {
			return true
		}
	}
	return false
}

func addFolderRetentionTags(st *objectstore.Store, fid int64, f *oxews.Folder, shape folderShape) error {
	wantPolicy := shape.wantsFieldURI("folder:PolicyTag")
	wantArchive := shape.wantsFieldURI("folder:ArchiveTag")
	if !wantPolicy && !wantArchive {
		return nil
	}
	stamp, err := st.GetFolderRetention(fid)
	if err != nil {
		return err
	}
	if wantPolicy && stamp.HasPolicyTag {
		f.PolicyTag = &oxews.RetentionTagType{
			IsExplicit: stamp.RetentionFlags&mapi.RetentionFlagExplicitTag != 0,
			Value:      stamp.PolicyTag,
		}
	}
	if wantArchive && stamp.HasArchiveTag {
		f.ArchiveTag = &oxews.RetentionTagType{
			IsExplicit: stamp.RetentionFlags&mapi.RetentionFlagExplicitArchiveTag != 0,
			Value:      stamp.ArchiveTag,
		}
	}
	return nil
}

// searchParameters reads a search folder's criteria as its SearchParameters,
// nil for a search folder whose criteria were never set.
func searchParameters(st *objectstore.Store, fid int64, idMailbox string) (*oxews.SearchParameters, error) {
	c, _, err := st.GetSearchCriteria(fid)
	if err != nil || c.Restriction == nil {
		return nil, err
	}
	expr, err := restrictionWriter{st}.write(*c.Restriction)
	if err != nil {
		return nil, err
	}
	traversal := "Shallow"
	if c.Flags&mapi.SearchRecursive != 0 {
		traversal = "Deep"
	}
	bases := make([]oxews.FolderID, 0, len(c.Scope))
	for _, base := range c.Scope {
		bases = append(bases, oxews.FolderID{ID: oxews.EncodeFolderIDFor(base, idMailbox)})
	}
	return &oxews.SearchParameters{
		Traversal:     traversal,
		Restriction:   oxews.Restriction{Expr: []oxews.SearchExpression{expr}},
		BaseFolderIDs: bases,
	}, nil
}

// folderPermissionSet reads a folder's access-control list as a wire PermissionSet.
// The always-present Default and Anonymous members are synthesized at no rights when
// the folder stores no row for them, so a reader always sees them (mirroring the
// permission table the store presents elsewhere). A calendar folder's set is
// the CalendarPermissionSet variant.
func folderPermissionSet(st *objectstore.Store, fid int64, calendar bool) (*oxews.PermissionSet, error) {
	entries, err := st.ListPermissions(fid)
	if err != nil {
		return nil, err
	}
	haveDefault, haveAnon := false, false
	for _, e := range entries {
		switch e.MemberID {
		case mapi.MemberIDDefault:
			haveDefault = true
		case mapi.MemberIDAnonymous:
			haveAnon = true
		}
	}
	if !haveDefault {
		entries = append(entries, objectstore.PermissionEntry{MemberID: mapi.MemberIDDefault, Name: "default", Rights: mapi.RightsNone})
	}
	if !haveAnon {
		entries = append(entries, objectstore.PermissionEntry{MemberID: mapi.MemberIDAnonymous, Name: "anonymous", Rights: mapi.RightsNone})
	}
	render := oxews.PermissionFromRights
	if calendar {
		render = oxews.CalendarPermissionFromRights
	}
	perms := make([]oxews.Permission, 0, len(entries))
	for _, e := range entries {
		perms = append(perms, render(e.MemberID, e.Name, e.Rights))
	}
	if calendar {
		return &oxews.PermissionSet{CalendarPermissions: perms}, nil
	}
	return &oxews.PermissionSet{Permissions: perms}, nil
}

// handleFindFolder answers FindFolder: it enumerates the children of each parent
// (Shallow = direct children, Deep = the whole subtree).
// getPublicRoot renders the public folders root as a synthetic, always-present
// container whose child count is the folders the caller may see. It never denies:
// an un-provisioned domain simply has zero visible children, the same uniform
// answer FindFolder gives. The root carries no grant of its own, so it is never
// run through the per-folder visibility gate.
func (s *Server) getPublicRoot(cache *storeCache, sess *session) folderResponseMessage {
	if nodeID, remote := s.remoteDomainNode(directory.AddressDomain(sess.user)); remote {
		return s.remotePublicRoot(nodeID, sess.user)
	}
	st, all, _, code := cache.open(sess, publicMailboxToken)
	if code != "" && code != codePublicAbsent {
		return folderErr(code)
	}
	count := 0
	if code == "" {
		for _, f := range all {
			if f.ParentID != nil {
				continue
			}
			rights, err := st.ResolvePermission(f.ID, sess.user)
			if err == nil && rights&mapi.FrightsVisible != 0 {
				count++
			}
		}
	}
	f := oxews.BuildFolder(oxews.FolderInput{
		FolderID:    int64(mapi.PublicFIDIPMSubtree),
		DisplayName: "Public Folders",
		Children:    count,
		Mailbox:     publicMailboxToken,
	})
	return folderResponseMessage{
		ResponseClass: "Success", ResponseCode: "NoError",
		Folders: &foldersWrap{Folders: []oxews.Folder{f}},
	}
}

func (s *Server) remotePublicRoot(nodeID int, user string) folderResponseMessage {
	resp, err := s.Bridge.PublicFolderCall(context.Background(), nodeID, podbridge.PublicFolderReq{
		Op: "visible", Domain: directory.AddressDomain(user), Caller: user,
	})
	count := 0
	if err == nil {
		count = len(resp.Folders)
	}
	f := oxews.BuildFolder(oxews.FolderInput{
		FolderID: int64(mapi.PublicFIDIPMSubtree), DisplayName: "Public Folders",
		Children: count, Mailbox: publicMailboxToken,
	})
	return folderResponseMessage{
		ResponseClass: "Success", ResponseCode: "NoError",
		Folders: &foldersWrap{Folders: []oxews.Folder{f}},
	}
}

// emptyFindFolder is a successful FindFolder result with no folders, the answer
// for a public folders root the caller can see nothing in (or whose domain has no
// public store): publicfoldersroot is a distinguished folder the protocol treats as
// always present, so "empty for you" is the honest, uniform response.
func emptyFindFolder() findFolderResponseMessage {
	return findFolderResponseMessage{
		ResponseClass: "Success", ResponseCode: "NoError",
		RootFolder: &findRootFolder{IncludesLastItemInRange: true},
	}
}

func (s *Server) handleFindFolder(w http.ResponseWriter, inner []byte, sess *session) {
	var req findFolderRequest
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "FindFolder: invalid request", err)
		return
	}
	cache := s.newStoreCache()
	defer cache.closeAll()
	deep := strings.EqualFold(req.Traversal, "Deep")

	var msgs []findFolderResponseMessage
	for _, tgt := range resolveTargets(req.ParentFolderIDs) {
		msgs = append(msgs, findFolderForTarget(cache, sess, tgt, deep, req.Restriction))
	}
	writeResponse(w, findFolderResponse{Messages: msgs})
}

// findFolderForTarget enumerates one requested parent folder's children, those
// the request's restriction matches when it carries one.
func findFolderForTarget(cache *storeCache, sess *session, tgt folderTarget, deep bool,
	restriction *oxews.Restriction) findFolderResponseMessage {
	if !tgt.ok {
		return findFolderError(tgt.code)
	}
	if resp, handled := tryRemoteFindPublicRoot(cache, sess, tgt); handled {
		return resp
	}
	st, all, isOwn, code := cache.openTarget(sess, tgt)
	if code != "" {
		return findPublicAbsentOrErr(tgt.public, code)
	}
	children, code := findFolderChildren(st, sess, tgt, all, isOwn, deep)
	if code == "" {
		children, code = restrictFolders(st, children, restriction)
	}
	if code != "" {
		return findFolderError(code)
	}
	elems, err := folderElements(st, children, all, delegatedMailbox(tgt, isOwn))
	if err != nil {
		return findFolderError("ErrorInternalServerError")
	}
	return findFolderResponseMessage{
		ResponseClass: "Success", ResponseCode: "NoError",
		RootFolder: &findRootFolder{
			TotalItemsInView:        len(elems),
			IncludesLastItemInRange: true,
			Folders:                 foldersWrap{Folders: elems},
		},
	}
}

func tryRemoteFindPublicRoot(cache *storeCache, sess *session, tgt folderTarget) (findFolderResponseMessage, bool) {
	if !tgt.public {
		return findFolderResponseMessage{}, false
	}
	if nodeID, remote := cache.s.remoteDomainNode(directory.AddressDomain(sess.user)); remote {
		return cache.s.remoteFindPublicRoot(nodeID, sess.user), true
	}
	return findFolderResponseMessage{}, false
}

func findPublicAbsentOrErr(isPublic bool, code string) findFolderResponseMessage {
	if isPublic && code == codePublicAbsent {
		return emptyFindFolder()
	}
	if code == codePublicAbsent {
		code = "ErrorFolderNotFound"
	}
	return findFolderError(code)
}

func (s *Server) remoteFindPublicRoot(nodeID int, user string) findFolderResponseMessage {
	resp, err := s.Bridge.PublicFolderCall(context.Background(), nodeID, podbridge.PublicFolderReq{
		Op: "visible", Domain: directory.AddressDomain(user), Caller: user,
	})
	if err != nil || len(resp.Folders) == 0 {
		return emptyFindFolder()
	}
	parentID := int64(mapi.PublicFIDIPMSubtree)
	elems := make([]oxews.Folder, 0, len(resp.Folders))
	for _, f := range resp.Folders {
		elems = append(elems, oxews.BuildFolder(oxews.FolderInput{
			FolderID:    f.ID,
			ParentID:    &parentID,
			DisplayName: f.DisplayName,
			Mailbox:     publicMailboxToken,
		}))
	}
	return findFolderResponseMessage{
		ResponseClass: "Success", ResponseCode: "NoError",
		RootFolder: &findRootFolder{
			TotalItemsInView:        len(elems),
			IncludesLastItemInRange: true,
			Folders:                 foldersWrap{Folders: elems},
		},
	}
}

// findFolderChildren selects the child folders one target contributes. For a
// public target, all is already the public store's IPM-subtree folders
// (ListFolders roots there): Shallow takes the top-level ones (nil parent under
// the subtree), Deep takes the whole set, and because the IPM subtree itself
// carries no grant its children are filtered per folder. For a private target,
// enumerating another mailbox's subfolders requires visibility on the parent.
func findFolderChildren(st *objectstore.Store, sess *session, tgt folderTarget,
	all []objectstore.FolderInfo, isOwn, deep bool) ([]objectstore.FolderInfo, string) {
	if tgt.public {
		var under []objectstore.FolderInfo
		for _, f := range all {
			if deep || f.ParentID == nil {
				under = append(under, f)
			}
		}
		vis, err := filterVisible(st, under, sess.user)
		if err != nil {
			return nil, "ErrorInternalServerError"
		}
		return vis, ""
	}
	if !isOwn {
		if code := folderVisibleAccess(st, tgt.fid, sess.user); code != "" {
			return nil, code
		}
	}
	if tgt.fid == int64(mapi.PrivateFIDFinder) {
		return finderChildren(st)
	}
	return collectChildren(all, tgt.fid, deep), ""
}

// restrictFolders keeps the folders a FindFolder restriction matches, evaluated
// on the properties the store serves for each folder. No restriction keeps them
// all.
func restrictFolders(st *objectstore.Store, folders []objectstore.FolderInfo, r *oxews.Restriction) ([]objectstore.FolderInfo, string) {
	res, code := restrictionReader{st}.read(r)
	if code != "" || res == nil {
		return folders, code
	}
	ids := make([]int64, len(folders))
	for i, f := range folders {
		ids[i] = f.ID
	}
	matched, err := st.MatchFolders(ids, *res)
	if err != nil {
		return nil, "ErrorInternalServerError"
	}
	kept := folders[:0:0]
	for _, f := range folders {
		if matched[f.ID] {
			kept = append(kept, f)
		}
	}
	return kept, ""
}

// finderChildren lists the search folders under Finder. The folder listing
// holds only the IPM subtree, and Finder hangs off the mailbox root, so its
// search folders are read from the store. A search folder has no subfolders, so
// a deep and a shallow traversal find the same folders.
func finderChildren(st *objectstore.Store) ([]objectstore.FolderInfo, string) {
	if err := st.MaterializeSearchFolderDefinitions(); err != nil {
		return nil, "ErrorInternalServerError"
	}
	found, err := st.SearchFolderChildren(int64(mapi.PrivateFIDFinder))
	if err != nil {
		return nil, "ErrorInternalServerError"
	}
	return found, ""
}

// findFolderError builds a FindFolder error response message.
func findFolderError(code string) findFolderResponseMessage {
	return findFolderResponseMessage{ResponseClass: "Error", ResponseCode: code}
}

// handleSyncFolderHierarchy answers SyncFolderHierarchy: an empty or stale
// SyncState reports every folder as a Create (a fresh prime); a matching
// SyncState reports the folders added/removed since, by diffing the live folder
// set against the snapshot persisted under the previous SyncState.
func (s *Server) handleSyncFolderHierarchy(w http.ResponseWriter, inner []byte, sess *session) {
	s.icsSync(sess.user, "folder-hierarchy")
	var req syncFolderHierarchyRequest
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "SyncFolderHierarchy: invalid request", err)
		return
	}
	st, all, ok := s.openFolders(w, sess)
	if !ok {
		return
	}
	defer closeStore(st)
	state, err := loadState(st)
	if err != nil {
		s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
		return
	}

	cur := make([]int64, len(all))
	for i, f := range all {
		cur[i] = f.ID
	}

	primed := req.SyncState != "" && req.SyncState == state.HierarchyState
	changes, err := hierarchyDiff(st, all, state.HierarchyFolders, primed)
	if err != nil {
		s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
		return
	}

	newToken := nextSyncState(state.HierarchyState)
	if err := updateState(st, func(s *ewsState) {
		s.HierarchyState, s.HierarchyFolders = newToken, cur
	}); err != nil {
		s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
		return
	}

	writeResponse(w, syncFolderHierarchyResponse{
		Messages: []syncHierarchyResponseMessage{{
			ResponseClass:             "Success",
			ResponseCode:              "NoError",
			SyncState:                 newToken,
			IncludesLastFolderInRange: true,
			Changes:                   changes,
		}},
	})
}

// hierarchyDiff builds the folder changes one SyncFolderHierarchy reports. A
// request whose SyncState this server did not issue is a fresh prime and gets
// every folder as a Create; a primed request gets the folders added and removed
// since the snapshot.
func hierarchyDiff(st *objectstore.Store, all []objectstore.FolderInfo, prev []int64, primed bool) (hierarchyChanges, error) {
	var changes hierarchyChanges
	if !primed {
		elems, err := folderElements(st, all, all, "")
		if err != nil {
			return hierarchyChanges{}, err
		}
		for _, e := range elems {
			changes.Create = append(changes.Create, createFolderChange{Folder: e})
		}
		return changes, nil
	}
	prevSet := make(map[int64]bool, len(prev))
	for _, id := range prev {
		prevSet[id] = true
	}
	curSet := make(map[int64]bool, len(all))
	for _, f := range all {
		curSet[f.ID] = true
		if prevSet[f.ID] {
			continue
		}
		e, err := buildFolderElem(st, f, childCount(all, f.ID), "")
		if err != nil {
			return hierarchyChanges{}, err
		}
		changes.Create = append(changes.Create, createFolderChange{Folder: e})
	}
	for _, id := range prev {
		if !curSet[id] {
			changes.Delete = append(changes.Delete, deleteFolderChange{
				FolderID: oxews.FolderID{ID: oxews.EncodeFolderID(id)},
			})
		}
	}
	return changes, nil
}

// --- helpers ---

// openFolders opens the session's store and lists its folders, writing a Fault
// and returning ok=false on error.
func (s *Server) openFolders(w http.ResponseWriter, sess *session) (*objectstore.Store, []objectstore.FolderInfo, bool) {
	st, err := objectstore.OpenExisting(sess.mailbox)
	if err != nil {
		s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
		return nil, nil, false
	}
	all, err := st.ListFolders()
	if err != nil {
		closeStore(st)
		s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
		return nil, nil, false
	}
	return st, all, true
}

// publicMailboxToken is the reserved "mailbox" that routes a folder id to the
// caller's own domain public store instead of a user mailbox. It contains
// characters no SMTP address can, so it never collides with a real mailbox; it is
// only ever encoded inside opaque folder ids, never rendered to the client. The
// store cache resolves it through the publicfolder service, which derives the
// domain from the authenticated caller, so a crafted id can never reach another
// tenant's public store.
const publicMailboxToken = "\x00public-folders"

// archiveMailboxToken routes a folder/item reference to the caller's own
// secondary Online Archive store ([MS-OXWSARCH]).
const archiveMailboxToken = "\x00archive"

// codePublicAbsent is an internal store-cache result meaning the caller's domain
// has no public store. It is never written to the wire: the publicfoldersroot
// enumeration maps it to an empty success, and a specific public-folder id maps it
// to ErrorFolderNotFound.
const codePublicAbsent = "\x00public-absent"

type folderTarget struct {
	fid              int64
	ok               bool
	code             string // when ok is false, the per-folder error code to report
	mailbox          string // target mailbox SMTP from the ref's Mailbox child; "" = the caller's own
	public           bool   // the publicfoldersroot distinguished id: enumerate the domain public store
	recoverable      bool   // Recoverable Items distinguished folder (Deletions/Purges/Versions/DiscoveryHolds)
	recoverableState int    // objectstore DeletedState* when recoverable is true
	archOwner        string // requested Mailbox on an archive distinguished id, checked for self-access
}

// filterVisible keeps only the folders the caller may see, those on which their
// effective rights include FrightsVisible, the per-folder ACL gate public-folder
// enumeration needs (grants live on each folder, not on the IPM subtree parent).
func filterVisible(st *objectstore.Store, infos []objectstore.FolderInfo, user string) ([]objectstore.FolderInfo, error) {
	out := make([]objectstore.FolderInfo, 0, len(infos))
	for _, f := range infos {
		rights, err := st.ResolvePermission(f.ID, user)
		if err != nil {
			return nil, err
		}
		if rights&mapi.FrightsVisible != 0 {
			out = append(out, f)
		}
	}
	return out, nil
}

// refMailbox returns the target SMTP a folder reference names via its Mailbox child,
// or "" when it targets the caller's own mailbox.
func refMailbox(m *delegateMailbox) string {
	if m != nil {
		return m.EmailAddress
	}
	return ""
}

// resolveTargets resolves the requested folder ids, distinguished names via the
// built-in map, opaque ids via the id codec. An unresolved id carries the right
// error code: a distinguished name we do not map is a folder this mailbox lacks
// (ErrorFolderNotFound), while an undecodable opaque id is malformed
// (ErrorInvalidRequest).
type recoverableFolderSpec struct {
	state   int
	archive bool
}

var recoverableDistinguishedFolders = map[string]recoverableFolderSpec{
	"recoverableitemsdeletions":             {state: objectstore.DeletedStateRecoverable, archive: false},
	"recoverableitemspurges":                {state: objectstore.DeletedStatePurgedHeld, archive: false},
	"recoverableitemsversions":              {state: objectstore.DeletedStateVersion, archive: false},
	"recoverableitemsdiscoveryholds":        {state: objectstore.DeletedStateDiscoveryHold, archive: false},
	"archiverecoverableitemsdeletions":      {state: objectstore.DeletedStateRecoverable, archive: true},
	"archiverecoverableitemspurges":         {state: objectstore.DeletedStatePurgedHeld, archive: true},
	"archiverecoverableitemsversions":       {state: objectstore.DeletedStateVersion, archive: true},
	"archiverecoverableitemsdiscoveryholds": {state: objectstore.DeletedStateDiscoveryHold, archive: true},
}

func resolveDistinguishedTarget(d refID) folderTarget {
	id := strings.ToLower(d.ID)
	if id == "publicfoldersroot" {
		return folderTarget{fid: int64(mapi.PublicFIDIPMSubtree), ok: true, mailbox: publicMailboxToken, public: true}
	}
	if rec, ok := recoverableDistinguishedFolders[id]; ok {
		if rec.archive {
			return folderTarget{code: "ErrorFolderNotFound", recoverable: true, recoverableState: rec.state, mailbox: archiveMailboxToken, archOwner: refMailbox(d.Mailbox)}
		}
		return folderTarget{code: "ErrorFolderNotFound", recoverable: true, recoverableState: rec.state, mailbox: refMailbox(d.Mailbox)}
	}
	if fid, ok := archiveDistinguishedFolders[id]; ok {
		return folderTarget{fid: fid, ok: true, mailbox: archiveMailboxToken, archOwner: refMailbox(d.Mailbox)}
	}
	if fid, ok := distinguishedFolders[id]; ok {
		return folderTarget{fid: fid, ok: true, mailbox: refMailbox(d.Mailbox)}
	}
	return folderTarget{code: "ErrorFolderNotFound"}
}

func resolveTargets(refs folderRefs) []folderTarget {
	var out []folderTarget
	for _, d := range refs.Distinguished {
		out = append(out, resolveDistinguishedTarget(d))
	}
	for _, f := range refs.Folders {
		fid, mb, err := oxews.DecodeFolderID(f.ID)
		if err != nil {
			out = append(out, folderTarget{code: "ErrorInvalidRequest"})
			continue
		}
		if mb == "" {
			mb = refMailbox(f.Mailbox)
		}
		public := mb == publicMailboxToken && fid == int64(mapi.PublicFIDIPMSubtree)
		out = append(out, folderTarget{fid: fid, ok: true, mailbox: mb, public: public})
	}
	return out
}

// storeCache opens mailbox stores on demand within one request and closes them all at
// the end, so a multi-folder request that crosses mailboxes opens each distinct store
// only once.
type storeCache struct {
	s       *Server
	stores  map[string]*objectstore.Store
	folders map[string][]objectstore.FolderInfo
}

func (s *Server) newStoreCache() *storeCache {
	return &storeCache{
		s:       s,
		stores:  map[string]*objectstore.Store{},
		folders: map[string][]objectstore.FolderInfo{},
	}
}

// open resolves a target mailbox (the caller's own when mailbox is empty or names the
// caller), opens it once, and returns its folder list and whether it is the caller's
// own mailbox. A non-empty code names the per-folder error to report instead.
func (c *storeCache) openTarget(sess *session, tgt folderTarget) (*objectstore.Store, []objectstore.FolderInfo, bool, string) {
	if tgt.archOwner != "" && !sameCaller(tgt.archOwner, sess.user) {
		return nil, nil, false, "ErrorAccessDenied"
	}
	return c.open(sess, tgt.mailbox)
}

func sameCaller(a, b string) bool {
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

func (c *storeCache) open(sess *session, mailbox string) (*objectstore.Store, []objectstore.FolderInfo, bool, string) {
	if mailbox == publicMailboxToken {
		return c.openPublic(sess)
	}
	if mailbox == archiveMailboxToken {
		return c.openArchive(sess)
	}
	dir, isOwn, code := c.mailboxDir(sess, mailbox)
	if code != "" {
		return nil, nil, false, code
	}
	if st, ok := c.stores[dir]; ok {
		return st, c.folders[dir], isOwn, ""
	}
	st, err := objectstore.OpenExisting(dir)
	if err != nil {
		return nil, nil, false, "ErrorInternalServerError"
	}
	all, err := st.ListFolders()
	if err != nil {
		closeStore(st)
		return nil, nil, false, "ErrorInternalServerError"
	}
	c.stores[dir] = st
	c.folders[dir] = all
	return st, all, isOwn, ""
}

// mailboxDir resolves the store directory an id's mailbox names, and whether it
// is the caller's own. Another mailbox is reached only within the caller's
// organization: folder grants speak for the owner's own organization only.
func (c *storeCache) mailboxDir(sess *session, mailbox string) (dir string, isOwn bool, code string) {
	if mailbox == "" || strings.EqualFold(mailbox, sess.user) {
		return sess.mailbox, true, ""
	}
	path, ok := c.s.accounts.Resolve(mailbox)
	if !ok {
		return "", false, "ErrorNonExistentMailbox"
	}
	if path == sess.mailbox {
		return path, true, ""
	}
	if reach, err := directory.MayReach(c.s.accounts, sess.user, mailbox); err != nil || !reach {
		return "", false, "ErrorAccessDenied"
	}
	return path, false, ""
}

// openPublic resolves the caller's own domain public store (never another tenant's:
// the domain comes from the authenticated caller, not from any id). It returns
// codePublicAbsent when the domain has no public store, isOwn=false so the per-folder
// ACL gate applies, and caches the handle by directory like any other store.
func (c *storeCache) openArchive(sess *session) (*objectstore.Store, []objectstore.FolderInfo, bool, string) {
	ar, ok := c.s.accounts.(directory.ArchiveResolver)
	if !ok {
		return nil, nil, false, "ErrorArchiveMailboxNotEnabled"
	}
	info, found, err := ar.GetArchiveInfo(sess.user)
	if err != nil {
		return nil, nil, false, "ErrorInternalServerError"
	}
	if !found || !info.Enabled || info.Maildir == "" {
		return nil, nil, false, "ErrorArchiveMailboxNotEnabled"
	}
	if st, cached := c.stores[info.Maildir]; cached {
		return st, c.folders[info.Maildir], true, ""
	}
	st, err := objectstore.OpenExisting(info.Maildir)
	if errors.Is(err, objectstore.ErrNotProvisioned) {
		return nil, nil, false, "ErrorArchiveMailboxNotEnabled"
	}
	if err != nil {
		return nil, nil, false, "ErrorInternalServerError"
	}
	all, err := st.ListFolders()
	if err != nil {
		closeStore(st)
		return nil, nil, false, "ErrorInternalServerError"
	}
	c.stores[info.Maildir] = st
	c.folders[info.Maildir] = all
	return st, all, true, ""
}

func (c *storeCache) openPublic(sess *session) (*objectstore.Store, []objectstore.FolderInfo, bool, string) {
	if c.s.Pub == nil {
		return nil, nil, false, codePublicAbsent
	}
	dir := c.s.Pub.DirForCaller(sess.user)
	if dir == "" {
		return nil, nil, false, codePublicAbsent
	}
	if st, ok := c.stores[dir]; ok {
		return st, c.folders[dir], false, ""
	}
	st, err := objectstore.OpenPublicExisting(dir)
	if errors.Is(err, objectstore.ErrNotProvisioned) {
		return nil, nil, false, codePublicAbsent
	}
	if err != nil {
		return nil, nil, false, "ErrorInternalServerError"
	}
	all, err := st.ListFolders()
	if err != nil {
		closeStore(st)
		return nil, nil, false, "ErrorInternalServerError"
	}
	c.stores[dir] = st
	c.folders[dir] = all
	return st, all, false, ""
}

func (c *storeCache) closeAll() {
	for _, st := range c.stores {
		closeStore(st)
	}
}

// openForItem opens the mailbox an item id targets, the caller's own when the id
// carries no mailbox, and enforces the caller's access to the item's folder. need is
// the frights bit the operation requires (read, edit, delete). A non-empty code names
// the per-item error to report; own-mailbox access is never gated. This is the single
// chokepoint every item-id-driven handler routes through, so a delegated id can never
// be misapplied to the caller's own store.
func (c *storeCache) openForItem(sess *session, id oxews.ItemID, need uint32) (*objectstore.Store, string) {
	st, _, isOwn, code := c.open(sess, id.Mailbox)
	if code != "" {
		return nil, code
	}
	if isOwn {
		code = checkItemFolder(st, id)
	} else {
		code = checkItemAccess(st, id, sess.user, need)
		if code == "" {
			code = checkPrivateItemAccess(st, id.Mailbox, sess.user, id.MessageID)
		}
	}
	if code != "" {
		return nil, code
	}
	return st, ""
}

// checkItemFolder proves the folder an item id names is the message's real parent
// and returns ErrorItemNotFound when it is not. The id's fields are client-supplied
// and independent, so without it an id naming one folder reaches a message of
// another: a calendar delete could remove a task. An id with no message id names
// a folder-level target and needs no check.
func checkItemFolder(st *objectstore.Store, id oxews.ItemID) string {
	if id.MessageID == 0 {
		return ""
	}
	parent, err := st.MessageFolder(id.MessageID)
	if errors.Is(err, objectstore.ErrNotFound) {
		return "ErrorItemNotFound"
	}
	if err != nil {
		return "ErrorInternalServerError"
	}
	if parent != id.FolderID {
		return "ErrorItemNotFound"
	}
	return ""
}

// checkItemAccess resolves the caller's rights for one item id, returning a
// non-empty per-item error code when the operation must be refused.
//
// An item id's fields are client-supplied and independent of one another, so the
// folder it names is first proven to be the message's REAL parent. Without that,
// a grant on one folder authorizes reading or writing any message id in the
// mailbox: the check would look at the granted folder while the operation ran on
// an unrelated message. An embedded message (no parent folder) is reached through
// its parent attachment, never by folder id, so it never matches here.
// The rights check runs first so a caller with no access to the named folder is
// refused identically whether or not the message id happens to exist, leaving no
// existence oracle behind the access denial.
func checkItemAccess(st *objectstore.Store, id oxews.ItemID, user string, need uint32) string {
	rights, err := st.ResolvePermission(id.FolderID, user)
	if err != nil {
		return "ErrorInternalServerError"
	}
	if rights&need == 0 {
		return "ErrorAccessDenied"
	}
	return checkItemFolder(st, id)
}

// folderErr builds a per-folder error response message.
func folderErr(code string) folderResponseMessage {
	return folderResponseMessage{ResponseClass: "Error", ResponseCode: code}
}

// folderElement resolves one folder id to its element, returning a non-empty
// error code when the folder is absent. The IPM subtree root is synthesized
// (it is not itself in the listing).
func folderElement(st *objectstore.Store, fid int64, idx map[int64]objectstore.FolderInfo, all []objectstore.FolderInfo, mailbox string) (oxews.Folder, string, error) {
	if fid == mapi.PrivateFIDIPMSubtree || fid == mapi.PrivateFIDRoot {
		return syntheticRoot(all, mailbox), "", nil
	}
	if info, ok := idx[fid]; ok {
		f, err := buildFolderElem(st, info, childCount(all, fid), mailbox)
		return f, "", err
	}
	// The folder is not in the visible tree. It may still exist: ListFolders omits a
	// hidden folder and every folder outside the IPM subtree, and a client addresses
	// those by id (Quick Contacts and IM Contacts List are hidden; the Finder folder,
	// which EWS names searchfolders, hangs off the mailbox root). Reporting them
	// absent makes a client that resolves the distinguished set retry the same batch
	// forever. The counts come from the store, because the listing holds no row for it.
	return folderOutsideTheTree(st, fid, mailbox)
}

// folderOutsideTheTree renders a folder the visible listing does not carry.
func folderOutsideTheTree(st *objectstore.Store, fid int64, mailbox string) (oxews.Folder, string, error) {
	info, ok, err := st.FolderInfoByID(fid)
	if err != nil {
		return oxews.Folder{}, "", err
	}
	if !ok {
		return oxews.Folder{}, "ErrorItemNotFound", nil
	}
	children, err := st.CountChildFolders(fid)
	if err != nil {
		return oxews.Folder{}, "", err
	}
	f, err := buildFolderElem(st, info, children, mailbox)
	return f, "", err
}

// folderElements builds folder elements for a slice of folder infos. mailbox is the
// target mailbox SMTP when the folders live in another mailbox (so the minted folder
// ids reopen it); empty for the caller's own.
func folderElements(st *objectstore.Store, infos, all []objectstore.FolderInfo, mailbox string) ([]oxews.Folder, error) {
	out := make([]oxews.Folder, 0, len(infos))
	for _, info := range infos {
		f, err := buildFolderElem(st, info, childCount(all, info.ID), mailbox)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, nil
}

// buildFolderElem renders a folder element with its live item counts and child
// count. mailbox tags the minted folder ids with the target mailbox (empty for own).
func buildFolderElem(st *objectstore.Store, info objectstore.FolderInfo, children int, mailbox string) (oxews.Folder, error) {
	search, err := st.IsSearchFolder(info.ID)
	if err != nil {
		return oxews.Folder{}, err
	}
	total, unread, err := folderCounts(st, info.ID, search)
	if err != nil {
		return oxews.Folder{}, err
	}
	cn, err := st.FolderMaxChangeNumber(info.ID)
	if err != nil {
		return oxews.Folder{}, err
	}
	props, err := st.GetFolderProperties(info.ID, mapi.PrContainerClass)
	if err != nil {
		return oxews.Folder{}, err
	}
	v, _ := props.Get(mapi.PrContainerClass)
	class, _ := v.(string)
	// A top-level folder (nil store parent) hangs off the IPM subtree root, so
	// clients can place it under the mailbox root when building the tree. A public
	// store's top-level folders hang off the public IPM subtree (publicfoldersroot),
	// not the private one, so the parent id round-trips to the right root.
	parent := info.ParentID
	if parent == nil {
		root := int64(mapi.PrivateFIDIPMSubtree)
		if mailbox == publicMailboxToken {
			root = int64(mapi.PublicFIDIPMSubtree)
		}
		parent = &root
	}
	return oxews.BuildFolder(oxews.FolderInput{
		FolderID:     info.ID,
		ParentID:     parent,
		ChangeNumber: cn,
		DisplayName:  info.DisplayName,
		Total:        total,
		Unread:       unread,
		Children:     children,
		Mailbox:      mailbox,
		Search:       search,
		Class:        class,
	}), nil
}

// folderCounts returns a folder's item and unread counts: a search folder holds
// no messages of its own, so its counts are those of the messages it finds.
func folderCounts(st *objectstore.Store, fid int64, search bool) (total, unread int, err error) {
	if search {
		return st.SearchFolderCounts(fid)
	}
	kind, err := folderKind(st, fid)
	if err != nil {
		return 0, 0, err
	}
	if kind != kindMail {
		objs, err := st.ListFolderObjects(fid)
		if err != nil {
			return 0, 0, err
		}
		return len(objs), 0, nil
	}
	return st.CountMessages(fid)
}

// syntheticRoot renders the IPM subtree root, which is not itself enumerated by
// ListFolders; its children are the top-level folders.
func syntheticRoot(all []objectstore.FolderInfo, mailbox string) oxews.Folder {
	return oxews.BuildFolder(oxews.FolderInput{
		FolderID:    mapi.PrivateFIDIPMSubtree,
		DisplayName: "Top of Information Store",
		Children:    childCount(all, mapi.PrivateFIDIPMSubtree),
		Mailbox:     mailbox,
	})
}

// folderIndex maps folder id to its info.
func folderIndex(all []objectstore.FolderInfo) map[int64]objectstore.FolderInfo {
	m := make(map[int64]objectstore.FolderInfo, len(all))
	for _, f := range all {
		m[f.ID] = f
	}
	return m
}

// childCount counts the direct children of a folder. The IPM subtree root's
// children are the top-level folders (reported with a nil ParentID).
func childCount(all []objectstore.FolderInfo, fid int64) int {
	root := fid == mapi.PrivateFIDIPMSubtree || fid == mapi.PrivateFIDRoot
	n := 0
	for _, f := range all {
		if root {
			if f.ParentID == nil {
				n++
			}
		} else if f.ParentID != nil && *f.ParentID == fid {
			n++
		}
	}
	return n
}

// collectChildren returns a parent's children (Shallow) or its whole subtree
// (Deep). The IPM subtree root's direct children are the top-level folders.
func collectChildren(all []objectstore.FolderInfo, parentFid int64, deep bool) []objectstore.FolderInfo {
	root := parentFid == mapi.PrivateFIDIPMSubtree || parentFid == mapi.PrivateFIDRoot
	var out []objectstore.FolderInfo
	for _, f := range all {
		isChild := f.ParentID != nil && *f.ParentID == parentFid
		if root {
			isChild = f.ParentID == nil
		}
		if isChild {
			out = append(out, f)
			if deep {
				out = append(out, collectChildren(all, f.ID, true)...)
			}
		}
	}
	return out
}
