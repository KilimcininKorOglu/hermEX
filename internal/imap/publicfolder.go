package imap

import (
	"context"
	"encoding/base64"
	"errors"
	"math"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
	"hermex/internal/publicfolder"
)

// The public folders shared namespace (RFC 2342). hermEX's IMAP hierarchy uses
// "/" as its delimiter, so the shared namespace presents the caller's domain
// public folders under "Public Folders/", matching Microsoft Exchange's IMAP
// convention. (Standard IMAP servers expose no public folders; this surface is
// grounded in RFC 2342 + Exchange wire-compatibility, the external-protocol
// mandate.)
const (
	publicNamespaceRoot   = "Public Folders"
	publicNamespacePrefix = "Public Folders/"
)

// isPublicName reports whether an IMAP mailbox name addresses the public folders
// namespace, returning the folder path beneath it ("" for the namespace root
// itself, which is not selectable).
func isPublicName(name string) (sub string, ok bool) {
	if name == publicNamespaceRoot {
		return "", true
	}
	if rest, found := strings.CutPrefix(name, publicNamespacePrefix); found {
		return rest, true
	}
	return "", false
}

// curStore returns the store the currently selected folder lives in: the public
// store when a public folder is selected, otherwise the caller's own mailbox.
// Every operation on the selected folder (FETCH/STORE/SEARCH/COPY source, the
// poll refresh) must route through here so it reaches the right store, folder ids
// are not unique across the two stores, so the selection's store and id only mean
// something together.
func (c *conn) curStore() *objectstore.Store {
	if c.selArchive {
		return c.archStore
	}
	if c.selPublic {
		return c.pubStore
	}
	return c.st
}

// openPub lazily opens the caller's own-domain public store and caches it for the
// connection's lifetime (closed alongside c.st at logout), mirroring how the own
// mailbox handle is held. The domain is always derived from the authenticated
// caller inside the publicfolder service, never supplied by the client, so a
// connection can never reach another tenant's public store. ok is false when the
// feature is unwired or the caller's domain has no public store.
func (c *conn) openPub() (*objectstore.Store, bool) {
	if c.pubStore != nil {
		return c.pubStore, true
	}
	if c.srv.Pub == nil {
		return nil, false
	}
	st, ok, err := c.srv.Pub.OpenForCaller(c.user)
	if err != nil {
		c.event(logging.LevelError, "publicfolder.open.fail", logging.Fields{"error": err.Error()})
		return nil, false
	}
	if !ok {
		return nil, false
	}
	c.pubStore = st
	return st, true
}

// publicFolderMatch holds a visible public folder and the caller's effective rights.
type publicFolderMatch struct {
	info   objectstore.FolderInfo
	rights uint32
}

// resolvePublicFolder finds a public folder by relative path ("Team" or
// "Team/Sub") in the caller's domain store and returns it with the caller's
// effective rights, only when the caller may see it (FrightsVisible).
func (c *conn) resolvePublicFolder(sub string) *publicFolderMatch {
	st, ok := c.openPub()
	if !ok {
		return nil
	}
	all, err := st.ListFolders()
	if err != nil {
		return nil
	}
	paths := publicFolderPaths(all)
	for _, f := range all {
		if paths[f.ID] != sub {
			continue
		}
		rights, err := st.ResolvePermission(f.ID, c.user)
		if err != nil || rights&mapi.FrightsVisible == 0 {
			return nil
		}
		return &publicFolderMatch{info: f, rights: rights}
	}
	return nil
}

func publicFolderPaths(folders []objectstore.FolderInfo) map[int64]string {
	byID := make(map[int64]objectstore.FolderInfo, len(folders))
	for _, f := range folders {
		byID[f.ID] = f
	}
	out := make(map[int64]string, len(folders))
	var build func(id int64, depth int) string
	build = func(id int64, depth int) string {
		if p, ok := out[id]; ok {
			return p
		}
		f, ok := byID[id]
		if !ok || depth > len(byID) {
			return ""
		}
		if f.ParentID == nil {
			out[id] = f.DisplayName
			return f.DisplayName
		}
		if parentPath := build(*f.ParentID, depth+1); parentPath != "" {
			out[id] = parentPath + hierarchySep + f.DisplayName
			return out[id]
		}
		out[id] = f.DisplayName
		return f.DisplayName
	}
	for _, f := range folders {
		build(f.ID, 0)
	}
	return out
}

func remotePublicFolderPaths(folders []publicfolder.Folder) map[int64]string {
	infos := make([]objectstore.FolderInfo, len(folders))
	for i, f := range folders {
		infos[i] = objectstore.FolderInfo{ID: f.ID, ParentID: f.ParentID, DisplayName: f.DisplayName}
	}
	return publicFolderPaths(infos)
}

func (c *conn) remotePubNodeID() (int, string, bool) {
	if c.srv == nil || c.srv.Pub == nil || c.srv.Bridge == nil {
		return 0, "", false
	}
	domain := directory.AddressDomain(c.user)
	if domain == "" {
		return 0, "", false
	}
	nodeID, remote := c.srv.Bridge.ResolveDomainRemote(domain)
	if !remote {
		return 0, "", false
	}
	return nodeID, domain, true
}

func (c *conn) remotePublicCall(nodeID int, req podbridge.PublicFolderReq) (podbridge.PublicFolderResp, error) {
	return c.srv.Bridge.PublicFolderCall(context.Background(), nodeID, req)
}

func (c *conn) findRemotePublicFolder(nodeID int, domain, sub string) *publicFolderMatch {
	resp, err := c.remotePublicCall(nodeID, podbridge.PublicFolderReq{
		Op: "visible", Domain: domain, Caller: c.user,
	})
	if err != nil {
		return nil
	}
	paths := remotePublicFolderPaths(resp.Folders)
	for _, f := range resp.Folders {
		if paths[f.ID] == sub {
			return &publicFolderMatch{
				info:   objectstore.FolderInfo{ID: f.ID, ParentID: f.ParentID, DisplayName: f.DisplayName},
				rights: f.Rights,
			}
		}
	}
	return nil
}

func (c *conn) lookupPublicFolder(sub string) *publicFolderMatch {
	if sub == "" {
		return nil
	}
	if nodeID, domain, remote := c.remotePubNodeID(); remote {
		return c.findRemotePublicFolder(nodeID, domain, sub)
	}
	return c.resolvePublicFolder(sub)
}

func isPublicRenameTarget(to string) bool {
	_, ok := isPublicName(strings.TrimSuffix(to, hierarchySep))
	return ok
}

func splitPublicPath(sub string) (parentSub, leaf string) {
	idx := strings.LastIndex(sub, hierarchySep)
	if idx < 0 {
		return "", sub
	}
	return sub[:idx], sub[idx+len(hierarchySep):]
}

func (c *conn) cmdCreatePublic(tag, sub string) {
	if errText := c.runPublicCreate(sub); errText != "" {
		c.no(tag, errText)
		return
	}
	c.ok(tag, "CREATE completed")
}

func (c *conn) runPublicCreate(sub string) string {
	if c.srv == nil || c.srv.Pub == nil {
		return "[NOPERM] public folders unavailable"
	}
	parentSub, leaf := splitPublicPath(sub)
	if sub == "" || parentSub == "" || leaf == "" {
		return "[NOPERM] top-level public folders require an administrator"
	}
	parent := c.lookupPublicFolder(parentSub)
	if parent == nil {
		return "[TRYCREATE] parent public folder does not exist"
	}
	if c.lookupPublicFolder(sub) != nil {
		return "mailbox already exists"
	}
	return c.createPublicSubfolder(parent.info.ID, leaf)
}

func (c *conn) createPublicSubfolder(parentFID int64, leaf string) string {
	fid, err := c.srv.Pub.CreateSubfolderForCaller(c.user, parentFID, leaf)
	switch {
	case errors.Is(err, publicfolder.ErrAccessDenied):
		return "[NOPERM] permission denied"
	case errors.Is(err, objectstore.ErrFolderExists):
		return "mailbox already exists"
	case err != nil || fid == 0:
		return "cannot create public folder"
	default:
		return ""
	}
}

func (c *conn) cmdDeletePublic(tag, sub string) {
	if c.srv == nil || c.srv.Pub == nil {
		c.no(tag, "[NOPERM] public folders unavailable")
		return
	}
	if sub == "" {
		c.no(tag, "[NOPERM] cannot delete public folders root")
		return
	}
	m := c.lookupPublicFolder(sub)
	if m == nil {
		c.no(tag, "no such mailbox")
		return
	}
	if m.info.ID < int64(mapi.PublicFIDUnassignedStart) || m.rights&mapi.FrightsOwner == 0 {
		c.no(tag, "[NOPERM] owner rights required to delete public folder")
		return
	}
	if err := c.srv.Pub.DeleteFolder(directory.AddressDomain(c.user), m.info.ID); err != nil {
		c.no(tag, "cannot delete public folder")
		return
	}
	c.ok(tag, "DELETE completed")
}

func (c *conn) cmdRenamePublic(tag, from, to string) {
	fid, newLeaf, errText := c.validatePublicRename(from, to)
	if errText != "" {
		c.no(tag, errText)
		return
	}
	if err := c.srv.Pub.RenameFolder(directory.AddressDomain(c.user), fid, newLeaf); err != nil {
		c.no(tag, "cannot rename public folder")
		return
	}
	c.ok(tag, "RENAME completed")
}

func parsePublicRenamePaths(from, to string) (fromSub, toSub, newLeaf, errText string) {
	fromSub, fromPub := isPublicName(from)
	toSub, toPub := isPublicName(to)
	if !fromPub || !toPub {
		return "", "", "", "[NOPERM] cannot rename across namespaces"
	}
	if fromSub == "" || toSub == "" {
		return "", "", "", "[NOPERM] cannot rename public folder"
	}
	fromParent, _ := splitPublicPath(fromSub)
	toParent, newLeaf := splitPublicPath(toSub)
	if fromParent != toParent || newLeaf == "" {
		return "", "", "", "[NOPERM] reparenting public folders via RENAME is not supported"
	}
	return fromSub, toSub, newLeaf, ""
}

func (c *conn) validatePublicRename(from, to string) (int64, string, string) {
	if c.srv == nil || c.srv.Pub == nil {
		return 0, "", "[NOPERM] cannot rename public folder"
	}
	fromSub, toSub, newLeaf, errText := parsePublicRenamePaths(from, to)
	if errText != "" {
		return 0, "", errText
	}
	m := c.lookupPublicFolder(fromSub)
	if m == nil {
		return 0, "", "no such mailbox"
	}
	if c.lookupPublicFolder(toSub) != nil {
		return 0, "", "destination already exists"
	}
	if m.rights&mapi.FrightsOwner == 0 {
		return 0, "", "[NOPERM] owner rights required to rename public folder"
	}
	return m.info.ID, newLeaf, ""
}

func mapPublicFolderMsgs(msgs []podbridge.PublicFolderMsg) []objectstore.MessageInfo {
	out := make([]objectstore.MessageInfo, 0, len(msgs))
	for _, m := range msgs {
		out = append(out, objectstore.MessageInfo{
			ID:           m.MessageID,
			UID:          m.UID,
			Flags:        int64(m.Flags),
			InternalDate: m.InternalDate,
			Size:         m.Size,
			Sender:       m.Sender,
			Subject:      m.Subject,
		})
	}
	return out
}

func (c *conn) loadRemotePublicMailbox(nodeID int, domain string, fid int64, path string) (*selectedMailbox, error) {
	msgsResp, err := c.remotePublicCall(nodeID, podbridge.PublicFolderReq{
		Op: "list_msgs", Domain: domain, Caller: c.user, FID: fid,
	})
	if err != nil || !msgsResp.Exists {
		return nil, errors.New("cannot list remote public folder")
	}
	statResp, err := c.remotePublicCall(nodeID, podbridge.PublicFolderReq{
		Op: "status", Domain: domain, Caller: c.user, FID: fid,
	})
	if err != nil || !statResp.Exists {
		return nil, errors.New("cannot read remote public folder status")
	}
	return &selectedMailbox{
		id:          fid,
		path:        path,
		uidValidity: statResp.UIDValidity,
		uidNext:     statResp.UIDNext,
		msgs:        mapPublicFolderMsgs(msgsResp.Messages),
	}, nil
}

func (c *conn) reloadSelected() (*selectedMailbox, error) {
	if c.selRemotePub {
		return c.loadRemotePublicMailbox(c.remotePubNode, c.remotePubDom, c.sel.id, c.sel.path)
	}
	return loadMailbox(c.curStore(), c.sel.id, c.sel.path)
}

func (c *conn) selGetMessageRaw(uid uint32) ([]byte, error) {
	if c.selRemotePub {
		resp, err := c.remotePublicCall(c.remotePubNode, podbridge.PublicFolderReq{
			Op: "get_raw", Domain: c.remotePubDom, Caller: c.user, FID: c.sel.id, UID: uid,
		})
		if err != nil || !resp.Exists {
			return nil, errors.New("remote message unavailable")
		}
		return base64.StdEncoding.DecodeString(resp.RawB64)
	}
	return c.curStore().GetMessageRaw(c.sel.id, uid)
}

func (c *conn) selSetMessageFlags(uid uint32, flags int64) error {
	if c.selRemotePub {
		// #nosec G115 -- IMAP flag bitmask fits in low 32 bits
		f32 := uint32(flags & math.MaxUint32)
		_, err := c.remotePublicCall(c.remotePubNode, podbridge.PublicFolderReq{
			Op: "set_flag", Domain: c.remotePubDom, Caller: c.user, FID: c.sel.id, UID: uid, Flags: f32,
		})
		return err
	}
	return c.curStore().SetMessageFlags(c.sel.id, uid, flags)
}

func (c *conn) selSoftDelete(uid uint32) error {
	if c.selRemotePub {
		_, err := c.remotePublicCall(c.remotePubNode, podbridge.PublicFolderReq{
			Op: "expunge", Domain: c.remotePubDom, Caller: c.user, FID: c.sel.id, UID: uid,
		})
		return err
	}
	return c.curStore().SoftDeleteMessage(c.sel.id, uid)
}

func (c *conn) remoteModSeqMap() (map[uint32]uint64, error) {
	resp, err := c.remotePublicCall(c.remotePubNode, podbridge.PublicFolderReq{
		Op: "list_msgs", Domain: c.remotePubDom, Caller: c.user, FID: c.sel.id,
	})
	if err != nil || !resp.Exists {
		return nil, errors.New("remote modseq unavailable")
	}
	out := make(map[uint32]uint64, len(resp.Messages))
	for _, m := range resp.Messages {
		if m.ModSeq >= 0 {
			out[m.UID] = uint64(m.ModSeq)
		}
	}
	return out, nil
}

func (c *conn) remoteHighestModSeq() (uint64, bool) {
	resp, err := c.remotePublicCall(c.remotePubNode, podbridge.PublicFolderReq{
		Op: "status", Domain: c.remotePubDom, Caller: c.user, FID: c.sel.id,
	})
	if err != nil || !resp.Exists {
		return 0, false
	}
	return resp.HighestMod, true
}

type appendTarget struct {
	st        *objectstore.Store
	fid       int64
	isPublic  bool
	isArchive bool
	remote    bool
	nodeID    int
	domain    string
}

func (c *conn) resolveAppendDestTarget(name string) (appendTarget, bool, string) {
	if sub, isPub := isPublicName(name); isPub {
		if nodeID, domain, remote := c.remotePubNodeID(); remote {
			return c.resolveRemotePublicAppend(nodeID, domain, sub)
		}
	}
	_, isPub := isPublicName(name)
	_, isArch := isArchiveName(name)
	st, fid, ok, errText := c.resolveAppendDest(name)
	return appendTarget{st: st, fid: fid, isPublic: isPub, isArchive: isArch}, ok, errText
}

func (c *conn) resolveRemotePublicAppend(nodeID int, domain, sub string) (appendTarget, bool, string) {
	if sub == "" {
		return appendTarget{}, false, "the public folders root is not a mailbox"
	}
	m := c.findRemotePublicFolder(nodeID, domain, sub)
	if m == nil {
		return appendTarget{}, false, "[TRYCREATE] no such mailbox"
	}
	if m.rights&mapi.FrightsCreate == 0 {
		return appendTarget{}, false, "[NOPERM] no post rights on this public folder"
	}
	return appendTarget{fid: m.info.ID, isPublic: true, remote: true, nodeID: nodeID, domain: domain}, true, ""
}

func (c *conn) appendToTarget(tgt appendTarget, raw []byte, date time.Time, flags int64) (objectstore.MessageInfo, error) {
	if tgt.remote {
		// #nosec G115 -- IMAP flag bitmask fits in low 32 bits
		f32 := uint32(flags & math.MaxUint32)
		resp, err := c.remotePublicCall(tgt.nodeID, podbridge.PublicFolderReq{
			Op:      "append_post",
			Domain:  tgt.domain,
			Caller:  c.user,
			Creator: c.user,
			FID:     tgt.fid,
			Flags:   f32,
			RawB64:  base64.StdEncoding.EncodeToString(raw),
		})
		if err != nil {
			return objectstore.MessageInfo{}, err
		}
		return objectstore.MessageInfo{UID: resp.UID, ID: resp.ID}, nil
	}
	if tgt.isPublic {
		return tgt.st.AppendPost(tgt.fid, raw, date, flags, objectstore.PostMeta{CreatorEmail: c.user})
	}
	if tgt.isArchive {
		if err := c.checkStoreQuotaForSize(tgt, int64(len(raw))); err != nil {
			return objectstore.MessageInfo{}, err
		}
	}
	return tgt.st.AppendMessage(tgt.fid, raw, date, flags)
}

func (c *conn) rollbackTarget(tgt appendTarget, uids []uint32) {
	if !tgt.remote {
		c.rollbackAppend(tgt.st, tgt.fid, uids)
		return
	}
	for _, uid := range uids {
		if _, err := c.remotePublicCall(tgt.nodeID, podbridge.PublicFolderReq{
			Op: "expunge", Domain: tgt.domain, Caller: c.user, FID: tgt.fid, UID: uid,
		}); err != nil {
			c.event(logging.LevelWarn, "rollback.remote.fail", logging.Fields{"folder": tgt.fid, "uid": uid, "error": err.Error()})
		}
	}
}

func (c *conn) targetUIDValidity(tgt appendTarget) (uint32, bool) {
	if tgt.remote {
		resp, err := c.remotePublicCall(tgt.nodeID, podbridge.PublicFolderReq{
			Op: "status", Domain: tgt.domain, Caller: c.user, FID: tgt.fid,
		})
		if err != nil || !resp.Exists {
			return 0, false
		}
		return resp.UIDValidity, true
	}
	return c.destUIDValidity(tgt.st, tgt.fid)
}

func (c *conn) sameSelectedTarget(tgt appendTarget) bool {
	if c.state != stateSelected || c.sel.id != tgt.fid {
		return false
	}
	if tgt.remote {
		return c.selRemotePub && c.remotePubNode == tgt.nodeID
	}
	return !c.selRemotePub && c.curStore() == tgt.st
}

// resolveAppendDest resolves an APPEND/COPY destination mailbox to the store and
// folder id it lives in, gating a public destination on post rights (FrightsCreate).
// On failure it returns the IMAP NO text to report.
func (c *conn) resolveAppendDest(name string) (st *objectstore.Store, fid int64, ok bool, errText string) {
	if sub, isPub := isPublicName(name); isPub {
		if sub == "" {
			return nil, 0, false, "the public folders root is not a mailbox"
		}
		m := c.resolvePublicFolder(sub)
		if m == nil {
			return nil, 0, false, "[TRYCREATE] no such mailbox"
		}
		if m.rights&mapi.FrightsCreate == 0 {
			return nil, 0, false, "[NOPERM] no post rights on this public folder"
		}
		return c.pubStore, m.info.ID, true, ""
	}
	if sub, isArch := isArchiveName(name); isArch {
		return c.resolveArchiveDest(sub)
	}
	tree, err := loadFolderTree(c.st)
	if err != nil {
		return nil, 0, false, "cannot read mailbox list"
	}
	node, found := tree.resolve(name)
	if !found {
		return nil, 0, false, "[TRYCREATE] no such mailbox"
	}
	return c.st, node.info.ID, true, ""
}

// selectPublic opens a public folder for SELECT/EXAMINE: it must be visible and
// readable (FrightsReadAny); the selection is read-only unless the caller also has
// post rights (FrightsCreate). It mirrors the own-mailbox SELECT response.
func (c *conn) selectPublic(tag, name, sub string, examine bool) {
	if sub == "" {
		c.failSelect(tag, "the public folders root is not selectable")
		return
	}
	if nodeID, domain, remote := c.remotePubNodeID(); remote {
		c.selectRemotePublic(tag, name, sub, examine, nodeID, domain)
		return
	}
	m := c.resolvePublicFolder(sub)
	if m == nil {
		c.failSelect(tag, "no such mailbox")
		return
	}
	if m.rights&mapi.FrightsReadAny == 0 {
		c.failSelect(tag, "[NOPERM] read access denied")
		return
	}
	sel, err := loadMailbox(c.pubStore, m.info.ID, name)
	if err != nil {
		c.failSelect(tag, "cannot open mailbox")
		return
	}
	c.sel = sel
	c.selArchive = false
	c.selPublic = true
	c.selRemotePub = false
	c.selPubRights = m.rights
	c.state = stateSelected
	c.readOnly = examine || m.rights&(mapi.FrightsEditAny|mapi.FrightsEditOwned|mapi.FrightsDeleteAny|mapi.FrightsDeleteOwned) == 0
	c.emitSelected(tag, sel, examine)
}

func (c *conn) selectRemotePublic(tag, name, sub string, examine bool, nodeID int, domain string) {
	m := c.findRemotePublicFolder(nodeID, domain, sub)
	if m == nil {
		c.failSelect(tag, "no such mailbox")
		return
	}
	if m.rights&mapi.FrightsReadAny == 0 {
		c.failSelect(tag, "[NOPERM] read access denied")
		return
	}
	sel, err := c.loadRemotePublicMailbox(nodeID, domain, m.info.ID, name)
	if err != nil {
		c.failSelect(tag, "cannot open mailbox")
		return
	}
	c.sel = sel
	c.selPublic = false
	c.selRemotePub = true
	c.selPubRights = m.rights
	c.remotePubNode = nodeID
	c.remotePubDom = domain
	c.state = stateSelected
	c.readOnly = examine || m.rights&(mapi.FrightsEditAny|mapi.FrightsEditOwned|mapi.FrightsDeleteAny|mapi.FrightsDeleteOwned) == 0
	c.emitSelected(tag, sel, examine)
}

// failSelect refuses a SELECT or EXAMINE. RFC 3501 6.3.1: a failed SELECT leaves
// no mailbox selected, so the previous selection is dropped before the NO; a
// client that believes nothing is selected must not have its next command land on
// the old mailbox.
func (c *conn) failSelect(tag, text string) {
	c.state = stateAuth
	c.sel = nil
	c.selPublic = false
	c.selRemotePub = false
	c.selPubRights = 0
	c.no(tag, text)
}

func (c *conn) selectedMsgCreator(m objectstore.MessageInfo) (string, bool) {
	if c.selRemotePub {
		resp, err := c.remotePublicCall(c.remotePubNode, podbridge.PublicFolderReq{
			Op: "msg_meta", Domain: c.remotePubDom, Caller: c.user, FID: c.sel.id, UID: m.UID,
		})
		return resp.Creator, err == nil && resp.Exists
	}
	creator, err := c.pubStore.MessageCreator(m.ID)
	return creator, err == nil
}

func (c *conn) canEditSelected(m objectstore.MessageInfo) bool {
	if !c.selPublic && !c.selRemotePub {
		return true
	}
	if c.selPubRights&mapi.FrightsEditAny != 0 {
		return true
	}
	if c.selPubRights&mapi.FrightsEditOwned == 0 {
		return false
	}
	creator, ok := c.selectedMsgCreator(m)
	return ok && objectstore.CanEditMessage(c.selPubRights, creator, c.user)
}

func (c *conn) canDeleteSelected(m objectstore.MessageInfo) bool {
	if !c.selPublic && !c.selRemotePub {
		return true
	}
	if c.selPubRights&mapi.FrightsDeleteAny != 0 {
		return true
	}
	if c.selPubRights&mapi.FrightsDeleteOwned == 0 {
		return false
	}
	creator, ok := c.selectedMsgCreator(m)
	return ok && objectstore.CanDeleteMessage(c.selPubRights, creator, c.user)
}

// statusMeta holds folder-level counters reported by STATUS.
type statusMeta struct {
	uidValidity uint32
	uidNext     uint32
	highModSeq  uint64
}

// readStatusMeta reads UIDVALIDITY, UIDNEXT, and HIGHESTMODSEQ for a folder,
// recording and returning any store read error.
func (c *conn) readStatusMeta(st *objectstore.Store, fid int64) (statusMeta, error) {
	uidv, err := st.UIDValidity(fid)
	if err != nil {
		c.event(logging.LevelError, "status.read.fail", logging.Fields{"folder": fid, "error": err.Error()})
		return statusMeta{}, err
	}
	uidn, err := st.UIDNext(fid)
	if err != nil {
		c.event(logging.LevelError, "status.read.fail", logging.Fields{"folder": fid, "error": err.Error()})
		return statusMeta{}, err
	}
	hms, err := st.FolderHighestModSeq(fid)
	if err != nil {
		c.event(logging.LevelError, "status.read.fail", logging.Fields{"folder": fid, "error": err.Error()})
		return statusMeta{}, err
	}
	return statusMeta{uidValidity: uidv, uidNext: uidn, highModSeq: hms}, nil
}

// statusPublic answers STATUS for a public folder. A folder LIST advertises must
// also answer STATUS (clients poll it for unread badges), so the gate is the same
// visibility check LIST uses; the counts come from the public store.
func (c *conn) statusPublic(tag, name, sub string, items []string) {
	if sub == "" {
		c.no(tag, "no such mailbox")
		return
	}
	if nodeID, domain, remote := c.remotePubNodeID(); remote {
		c.statusRemotePublic(tag, name, sub, items, nodeID, domain)
		return
	}
	m := c.resolvePublicFolder(sub)
	if m == nil {
		c.no(tag, "no such mailbox")
		return
	}
	st := c.pubStore // resolvePublicFolder opened it
	msgs, err := st.ListMessages(m.info.ID)
	if err != nil {
		c.no(tag, "cannot read mailbox")
		return
	}
	meta, err := c.readStatusMeta(st, m.info.ID)
	if err != nil {
		c.no(tag, "cannot read mailbox")
		return
	}
	c.untagged("STATUS %s (%s)", safeQuoted(name), statusParts(items, msgs, meta.uidValidity, meta.uidNext, meta.highModSeq))
	c.ok(tag, "STATUS completed")
}

func (c *conn) statusRemotePublic(tag, name, sub string, items []string, nodeID int, domain string) {
	m := c.findRemotePublicFolder(nodeID, domain, sub)
	if m == nil {
		c.no(tag, "no such mailbox")
		return
	}
	msgsResp, err := c.remotePublicCall(nodeID, podbridge.PublicFolderReq{
		Op: "list_msgs", Domain: domain, Caller: c.user, FID: m.info.ID,
	})
	if err != nil || !msgsResp.Exists {
		c.no(tag, "cannot read mailbox")
		return
	}
	statResp, err := c.remotePublicCall(nodeID, podbridge.PublicFolderReq{
		Op: "status", Domain: domain, Caller: c.user, FID: m.info.ID,
	})
	if err != nil || !statResp.Exists {
		c.no(tag, "cannot read mailbox")
		return
	}
	msgs := mapPublicFolderMsgs(msgsResp.Messages)
	c.untagged("STATUS %s (%s)", safeQuoted(name), statusParts(items, msgs, statResp.UIDValidity, statResp.UIDNext, statResp.HighestMod))
	c.ok(tag, "STATUS completed")
}

// emitHighestModSeq reports HIGHESTMODSEQ or NOMODSEQ when the folder modseq
// cannot be read (RFC 7162 3.1.2).
func (c *conn) emitHighestModSeq() {
	if hi, ok := c.highestModSeq(); ok {
		c.untagged("OK [HIGHESTMODSEQ %d] modseq", hi)
		return
	}
	c.untagged("OK [NOMODSEQ] no mod-sequences")
}

// emitSelected writes the untagged SELECT/EXAMINE response and the tagged OK,
// keying the read-only status on c.readOnly (a SELECT of a public folder the
// caller cannot post to is downgraded to read-only).
func (c *conn) emitSelected(tag string, sel *selectedMailbox, examine bool) {
	c.untagged("%d EXISTS", sel.maxSeq())
	c.untagged("0 RECENT")
	c.untagged(`FLAGS (%s)`, supportedFlagNames())
	if c.readOnly {
		c.untagged(`OK [PERMANENTFLAGS ()] read-only, no permanent flags`)
	} else {
		c.untagged(`OK [PERMANENTFLAGS (%s)] limited`, supportedFlagNames())
	}
	c.untagged("OK [UIDVALIDITY %d] validity", sel.uidValidity)
	c.untagged("OK [UIDNEXT %d] next uid", sel.uidNext)
	if u := sel.firstUnseen(); u != 0 {
		c.untagged("OK [UNSEEN %d] first unseen", u)
	}
	// CONDSTORE (RFC 7162): report the mailbox HIGHESTMODSEQ once the session has
	// enabled CONDSTORE, so the client has a sync baseline.
	if c.condstore {
		c.emitHighestModSeq()
	}
	// QRESYNC SELECT (RFC 7162): emit VANISHED (EARLIER) and the changed-message
	// FETCH before the tagged OK, then clear the pending request.
	if c.qrActive {
		c.emitQResync(sel)
		c.qrActive = false
	}
	verb := "SELECT"
	if examine {
		verb = "EXAMINE"
	}
	status := "[READ-WRITE]"
	if c.readOnly {
		status = "[READ-ONLY]"
	}
	c.ok(tag, status+" "+verb+" completed")
}

// listPublicFolders appends the caller's ACL-visible public folders to a LIST/LSUB
// response.
func (c *conn) listPublicFolders(verb, full string) {
	if nodeID, domain, remote := c.remotePubNodeID(); remote {
		c.listRemotePublicFolders(verb, full, nodeID, domain)
		return
	}
	st, ok := c.openPub()
	if !ok {
		return
	}
	all, err := st.ListFolders()
	if err != nil {
		return
	}
	paths := publicFolderPaths(all)
	visible := c.visiblePublicFolders(st, all)
	c.emitPublicList(verb, full, visible, paths)
}

func (c *conn) listRemotePublicFolders(verb, full string, nodeID int, domain string) {
	resp, err := c.remotePublicCall(nodeID, podbridge.PublicFolderReq{
		Op: "visible", Domain: domain, Caller: c.user,
	})
	if err != nil || len(resp.Folders) == 0 {
		return
	}
	paths := remotePublicFolderPaths(resp.Folders)
	infos := make([]objectstore.FolderInfo, len(resp.Folders))
	for i, f := range resp.Folders {
		infos[i] = objectstore.FolderInfo{ID: f.ID, ParentID: f.ParentID, DisplayName: f.DisplayName}
	}
	c.emitPublicList(verb, full, infos, paths)
}

func (c *conn) emitPublicList(verb, full string, visible []objectstore.FolderInfo, paths map[int64]string) {
	if len(visible) == 0 {
		return
	}
	hasChild := make(map[int64]bool, len(visible))
	for _, f := range visible {
		if f.ParentID != nil {
			hasChild[*f.ParentID] = true
		}
	}
	if imapMatch(full, publicNamespaceRoot) {
		c.untagged(`%s (\HasChildren \Noselect) "%s" %s`, verb, hierarchySep, safeQuoted(publicNamespaceRoot))
	}
	for _, f := range visible {
		rel := paths[f.ID]
		if rel == "" {
			continue
		}
		path := publicNamespacePrefix + rel
		if !imapMatch(full, path) {
			continue
		}
		attr := `\HasNoChildren`
		if hasChild[f.ID] {
			attr = `\HasChildren`
		}
		c.untagged(`%s (%s) "%s" %s`, verb, attr, hierarchySep, safeQuoted(path))
	}
}

// visiblePublicFolders narrows a public store's folders to all ones the caller
// holds visibility on.
func (c *conn) visiblePublicFolders(st *objectstore.Store, all []objectstore.FolderInfo) []objectstore.FolderInfo {
	var visible []objectstore.FolderInfo
	for _, f := range all {
		rights, err := st.ResolvePermission(f.ID, c.user)
		if err != nil || rights&mapi.FrightsVisible == 0 {
			continue
		}
		visible = append(visible, f)
	}
	return visible
}

// cmdNamespace answers the NAMESPACE command (RFC 2342): a personal namespace at
// the mailbox root, no other-users namespace, and the public folders shared
// namespace. The delimiter matches the LIST hierarchy delimiter so clients parse
// "Public Folders/" correctly.
func (c *conn) cmdNamespace(tag string) {
	if c.state == stateNotAuth {
		c.no(tag, "must authenticate first")
		return
	}
	if _, _, hasArchive := c.openArchive(); hasArchive {
		c.untagged(`NAMESPACE (("" "%s")("%s" "%s")) NIL (("%s" "%s"))`, hierarchySep, archiveNamespacePrefix, hierarchySep, publicNamespacePrefix, hierarchySep)
	} else {
		c.untagged(`NAMESPACE (("" "%s")) NIL (("%s" "%s"))`, hierarchySep, publicNamespacePrefix, hierarchySep)
	}
	c.ok(tag, "NAMESPACE completed")
}
