package imap

import (
	"fmt"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

const (
	otherUsersRoot   = "Other Users"
	otherUsersPrefix = "Other Users/"
)

// parseOtherUsersName reports whether name addresses the RFC 2342 Other Users
// namespace ("Other Users", "Other Users/<owner>", or "Other Users/<owner>/<sub>").
func parseOtherUsersName(name string) (owner, sub string, ok bool) {
	if name == otherUsersRoot {
		return "", "", true
	}
	rest, found := strings.CutPrefix(name, otherUsersPrefix)
	if !found {
		return "", "", false
	}
	owner, sub, hasSub := strings.Cut(rest, hierarchySep)
	if !hasSub {
		return owner, "", true
	}
	return owner, sub, true
}

func isOtherUserRenameTarget(to string) bool {
	_, _, ok := parseOtherUsersName(strings.TrimSuffix(to, hierarchySep))
	return ok
}

func (c *conn) closeSharedStores() {
	for owner, st := range c.sharedStores {
		c.closeStore("shared.close.fail", st)
		delete(c.sharedStores, owner)
	}
}

func (c *conn) scopedMailboxes() []directory.SharedMailbox {
	if c.srv == nil || c.user == "" {
		return nil
	}
	if lister := c.findScopedLister(); lister != nil {
		list, err := lister.ScopedMailboxes(c.user)
		if err != nil {
			c.event(logging.LevelWarn, "otherusers.scope.fail", logging.Fields{"error": err.Error()})
			return nil
		}
		return list
	}
	if lister := c.findSharedLister(); lister != nil {
		list, err := lister.SharedMailboxes(c.user)
		if err != nil {
			c.event(logging.LevelWarn, "otherusers.shared.fail", logging.Fields{"error": err.Error()})
			return nil
		}
		return list
	}
	return nil
}

func (c *conn) findScopedLister() directory.ScopedMailboxLister {
	if l, ok := c.srv.Accounts.(directory.ScopedMailboxLister); ok {
		return l
	}
	if l, ok := c.srv.Auth.(directory.ScopedMailboxLister); ok {
		return l
	}
	return nil
}

func (c *conn) findSharedLister() directory.SharedMailboxLister {
	if l, ok := c.srv.Accounts.(directory.SharedMailboxLister); ok {
		return l
	}
	if l, ok := c.srv.Auth.(directory.SharedMailboxLister); ok {
		return l
	}
	return nil
}

func (c *conn) isLocalScopedMailbox(owner string) (directory.SharedMailbox, bool) {
	for _, entry := range c.scopedMailboxes() {
		if !strings.EqualFold(entry.Address, owner) {
			continue
		}
		if c.srv.Cluster != nil {
			if dec, resolved := c.srv.Cluster.ResolveUser(entry.Address); resolved && !dec.Local {
				return directory.SharedMailbox{}, false
			}
		}
		return entry, entry.StorePath != ""
	}
	return directory.SharedMailbox{}, false
}

func (c *conn) openSharedStore(owner string) (*objectstore.Store, bool) {
	if owner == "" || strings.EqualFold(owner, c.user) {
		return nil, false
	}
	key := strings.ToLower(strings.TrimSpace(owner))
	if st, ok := c.sharedStores[key]; ok {
		return st, true
	}
	entry, ok := c.isLocalScopedMailbox(owner)
	if !ok {
		return nil, false
	}
	st, err := objectstore.OpenExisting(entry.StorePath)
	if err != nil {
		return nil, false
	}
	if !callerMayOpenSharedStore(st, c.user) {
		c.closeStore("shared.denied.close.fail", st)
		return nil, false
	}
	if c.sharedStores == nil {
		c.sharedStores = make(map[string]*objectstore.Store)
	}
	c.sharedStores[key] = st
	return st, true
}

func callerMayOpenSharedStore(st *objectstore.Store, caller string) bool {
	if owner, err := st.IsStoreOwner(caller); err == nil && owner {
		return true
	}
	if granted, err := st.HasFolderGrant(caller); err == nil && granted {
		return true
	}
	if dels, err := st.GetDelegates(); err == nil {
		for _, d := range dels {
			if strings.EqualFold(d, caller) {
				return true
			}
		}
	}
	return false
}

type otherUserFolder struct {
	node   *folderNode
	rights uint32
}

type otherUserEntry struct {
	owner       string
	store       *objectstore.Store
	hidePrivate bool
	folders     []otherUserFolder
}

func (c *conn) accessibleOtherUsers() []otherUserEntry {
	candidates := c.scopedMailboxes()
	if len(candidates) == 0 {
		return nil
	}
	var out []otherUserEntry
	for _, cand := range candidates {
		st, ok := c.openSharedStore(cand.Address)
		if !ok {
			continue
		}
		folders := c.visibleOtherUserFolders(st)
		if len(folders) == 0 {
			continue
		}
		out = append(out, otherUserEntry{
			owner:       cand.Address,
			store:       st,
			hidePrivate: c.shouldHidePrivate(st),
			folders:     folders,
		})
	}
	return out
}

func (c *conn) visibleOtherUserFolders(st *objectstore.Store) []otherUserFolder {
	tree, err := loadFolderTree(st)
	if err != nil {
		return nil
	}
	var out []otherUserFolder
	for _, n := range tree.nodes {
		isMail, mailErr := st.IsMailFolder(n.info.ID)
		if mailErr != nil || !isMail {
			continue
		}
		rights, permErr := st.ResolvePermission(n.info.ID, c.user)
		if permErr != nil || rights&mapi.FrightsVisible == 0 {
			continue
		}
		out = append(out, otherUserFolder{node: n, rights: rights})
	}
	return out
}

func (c *conn) resolveOtherUserFolder(owner, sub string) (*objectstore.Store, otherUserFolder, bool) {
	if owner == "" || sub == "" {
		return nil, otherUserFolder{}, false
	}
	st, ok := c.openSharedStore(owner)
	if !ok {
		return nil, otherUserFolder{}, false
	}
	tree, err := loadFolderTree(st)
	if err != nil {
		return nil, otherUserFolder{}, false
	}
	node, found := tree.resolve(sub)
	if !found {
		return nil, otherUserFolder{}, false
	}
	isMail, mailErr := st.IsMailFolder(node.info.ID)
	if mailErr != nil || !isMail {
		return nil, otherUserFolder{}, false
	}
	rights, permErr := st.ResolvePermission(node.info.ID, c.user)
	if permErr != nil || rights&mapi.FrightsVisible == 0 {
		return nil, otherUserFolder{}, false
	}
	return st, otherUserFolder{node: node, rights: rights}, true
}

func (c *conn) shouldHidePrivate(st *objectstore.Store) bool {
	if st == nil {
		return true
	}
	allowed, err := st.DelegateCanViewPrivate(c.user)
	return err != nil || !allowed
}

func filterOtherUserMessages(st *objectstore.Store, msgs []objectstore.MessageInfo, hidePrivate bool) []objectstore.MessageInfo {
	if !hidePrivate || st == nil {
		return msgs
	}
	out := make([]objectstore.MessageInfo, 0, len(msgs))
	for i := range msgs {
		if !isPrivateSensitivityMessage(st, msgs[i].ID) {
			out = append(out, msgs[i])
		}
	}
	return out
}

func isPrivateSensitivityMessage(st *objectstore.Store, msgID int64) bool {
	props, err := st.GetMessageProperties(msgID, mapi.PrSensitivity)
	if err != nil {
		return false
	}
	raw, ok := props.Get(mapi.PrSensitivity)
	if !ok {
		return false
	}
	sens, ok := raw.(int32)
	return ok && sens >= 2
}

func (c *conn) selectOtherUser(tag, name, owner, sub string, examine bool) {
	if owner == "" || sub == "" {
		c.failSelect(tag, "mailbox cannot be selected")
		return
	}
	st, f, ok := c.resolveOtherUserFolder(owner, sub)
	if !ok || f.rights&mapi.FrightsReadAny == 0 {
		// RFC 4314 §6: do not leak mailbox existence when caller lacks lookup/read access.
		c.failSelect(tag, "no such mailbox")
		return
	}
	sel, err := loadMailbox(st, f.node.info.ID, name)
	if err != nil {
		c.failSelect(tag, "cannot open mailbox")
		return
	}
	hidePrivate := c.shouldHidePrivate(st)
	sel.msgs = filterOtherUserMessages(st, sel.msgs, hidePrivate)

	c.emitClosedIfRev2()
	c.resetSelection()
	c.sel = sel
	c.selShared = true
	c.selSharedOwner = owner
	c.selSharedStore = st
	c.selSharedHidePrivate = hidePrivate
	c.selPubRights = f.rights
	c.state = stateSelected
	c.readOnly = examine || f.rights&(mapi.FrightsEditAny|mapi.FrightsEditOwned|mapi.FrightsDeleteAny|mapi.FrightsDeleteOwned) == 0
	c.emitSelected(tag, sel, examine)
}

func (c *conn) statusOtherUser(tag, name, owner, sub string, items []string) {
	if owner == "" || sub == "" {
		c.no(tag, "no such mailbox")
		return
	}
	st, f, ok := c.resolveOtherUserFolder(owner, sub)
	if !ok || f.rights&mapi.FrightsReadAny == 0 {
		c.no(tag, "no such mailbox")
		return
	}
	msgs, err := st.ListMessages(f.node.info.ID)
	if err != nil {
		c.no(tag, "cannot read mailbox")
		return
	}
	msgs = filterOtherUserMessages(st, msgs, c.shouldHidePrivate(st))
	meta, err := c.readStatusMeta(st, f.node.info.ID)
	if err != nil {
		c.no(tag, "cannot read mailbox")
		return
	}
	d := statusData{
		msgs: msgs, uidValidity: meta.uidValidity, uidNext: meta.uidNext,
		highModSeq: meta.highModSeq, mailboxID: storeMailboxID(st, f.node.info.ID),
		appendLimit: c.srv.EffectiveLiteralLimit(),
	}
	c.untagged("STATUS %s (%s)", c.wireMailbox(name), statusParts(items, d))
	c.ok(tag, "STATUS completed")
}

func (c *conn) resolveOtherUserDest(owner, sub string) (*objectstore.Store, int64, bool, string) {
	if owner == "" || sub == "" {
		return nil, 0, false, "cannot append to namespace root"
	}
	st, f, ok := c.resolveOtherUserFolder(owner, sub)
	if !ok {
		return nil, 0, false, "[TRYCREATE] no such mailbox"
	}
	if f.rights&mapi.FrightsCreate == 0 {
		return nil, 0, false, "[NOPERM] no insert rights on this mailbox"
	}
	return st, f.node.info.ID, true, ""
}

func (c *conn) resolveOtherUserACLFolder(owner, sub string) *aclFolder {
	if owner == "" || sub == "" {
		return nil
	}
	st, f, ok := c.resolveOtherUserFolder(owner, sub)
	if !ok {
		return nil
	}
	return &aclFolder{st: st, fid: f.node.info.ID, ownPrivate: false}
}

func (c *conn) writeOtherUserQuotaRoot(tag, mailbox, owner, sub string) {
	st, _, ok := c.resolveOtherUserFolder(owner, sub)
	if !ok {
		c.no(tag, "no such mailbox")
		return
	}
	root := otherUsersPrefix + owner
	c.untagged("QUOTAROOT %s %s", c.wireMailbox(mailbox), c.wireMailbox(root))
	q, err := st.GetQuota()
	if err != nil {
		c.no(tag, "cannot read quota")
		return
	}
	used, err := st.MailboxSize()
	if err != nil {
		c.no(tag, "cannot read quota")
		return
	}
	c.emitQuota(root, q, used)
	c.ok(tag, "GETQUOTAROOT completed")
}

func (c *conn) cmdCreateOtherUser(tag, owner, sub string) {
	if owner == "" || sub == "" {
		c.no(tag, "[NOPERM] cannot create namespace root")
		return
	}
	st, ok := c.openSharedStore(owner)
	if !ok {
		c.no(tag, "[NOPERM] shared mailbox unavailable")
		return
	}
	parentID, leaf, errText := c.validateOtherUserCreateParent(st, sub)
	if errText != "" {
		c.no(tag, errText)
		return
	}
	fid, err := st.CreateFolder(parentID, leaf)
	if err != nil {
		c.no(tag, "cannot create mailbox")
		return
	}
	c.ok(tag, fmt.Sprintf("[MAILBOXID (%s)] CREATE completed", storeMailboxID(st, fid)))
}

func (c *conn) validateOtherUserCreateParent(st *objectstore.Store, sub string) (*int64, string, string) {
	tree, err := loadFolderTree(st)
	if err != nil {
		return nil, "", "cannot read mailbox list"
	}
	if tree.has(sub) {
		return nil, "", "mailbox already exists"
	}
	parentPath, leaf := splitPublicPath(sub)
	if parentPath == "" {
		owner, ownerErr := st.IsStoreOwner(c.user)
		if ownerErr != nil || !owner {
			return nil, "", "[NOPERM] store owner required for top-level folder"
		}
		return nil, leaf, ""
	}
	parent, found := tree.resolve(parentPath)
	if !found {
		return nil, "", "[TRYCREATE] parent mailbox does not exist"
	}
	rights, permErr := st.ResolvePermission(parent.info.ID, c.user)
	if permErr != nil || rights&mapi.FrightsCreateSubfolder == 0 {
		return nil, "", "[NOPERM] permission denied"
	}
	id := parent.info.ID
	return &id, leaf, ""
}

func (c *conn) cmdDeleteOtherUser(tag, owner, sub string) {
	if owner == "" || sub == "" || strings.EqualFold(sub, inboxName) {
		c.no(tag, "[NOPERM] cannot delete this mailbox")
		return
	}
	st, f, ok := c.resolveOtherUserFolder(owner, sub)
	if !ok {
		c.no(tag, "no such mailbox")
		return
	}
	if f.rights&mapi.FrightsOwner == 0 {
		c.no(tag, "[NOPERM] owner rights required to delete mailbox")
		return
	}
	if err := st.DeleteFolder(f.node.info.ID); err != nil {
		c.no(tag, "cannot delete mailbox")
		return
	}
	c.ok(tag, "DELETE completed")
}

func (c *conn) cmdRenameOtherUser(tag, from, to string) {
	fromOwner, fromSub, toSub, errText := parseOtherUserRenamePair(from, to)
	if errText != "" {
		c.no(tag, errText)
		return
	}
	st, f, ok := c.resolveOtherUserFolder(fromOwner, fromSub)
	if !ok {
		c.no(tag, "no such mailbox")
		return
	}
	if f.rights&mapi.FrightsOwner == 0 {
		c.no(tag, "[NOPERM] owner rights required to rename mailbox")
		return
	}
	tree, err := loadFolderTree(st)
	if err != nil {
		c.no(tag, "cannot read mailbox list")
		return
	}
	if refusal := c.applyOtherUserRename(st, tree, f.node.info.ID, toSub); refusal != "" {
		c.no(tag, refusal)
		return
	}
	c.ok(tag, "RENAME completed")
}

func parseOtherUserRenamePair(from, to string) (owner, fromSub, toSub, errText string) {
	fromOwner, fromSub, fromOK := parseOtherUsersName(from)
	toOwner, toSub, toOK := parseOtherUsersName(to)
	if !fromOK || !toOK || !strings.EqualFold(fromOwner, toOwner) || fromSub == "" || toSub == "" {
		return "", "", "", "[NOPERM] cannot rename across namespaces"
	}
	if strings.EqualFold(fromSub, inboxName) {
		return "", "", "", "renaming INBOX is not supported"
	}
	return fromOwner, fromSub, toSub, ""
}

func (c *conn) applyOtherUserRename(st *objectstore.Store, tree *folderTree, fid int64, toSub string) string {
	if tree.has(toSub) {
		return "destination already exists"
	}
	parentID, leaf, errText := c.validateOtherUserCreateParent(st, toSub)
	if errText != "" {
		return errText
	}
	if err := st.RenameFolder(fid, parentID, leaf); err != nil {
		return "cannot rename mailbox"
	}
	return ""
}
