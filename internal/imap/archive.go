package imap

import (
	"errors"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/objectstore"
)

const (
	archiveNamespaceRoot   = "Online Archive"
	archiveNamespacePrefix = "Online Archive/"
)

// isArchiveName reports whether an IMAP mailbox name addresses the user's
// secondary Online Archive personal namespace.
func isArchiveName(name string) (sub string, ok bool) {
	if name == archiveNamespaceRoot {
		return "", true
	}
	if rest, found := strings.CutPrefix(name, archiveNamespacePrefix); found {
		return rest, true
	}
	return "", false
}

func isArchiveRenameTarget(to string) bool {
	_, ok := isArchiveName(strings.TrimSuffix(to, hierarchySep))
	return ok
}

func (c *conn) archiveResolver() directory.ArchiveResolver {
	if c.srv == nil {
		return nil
	}
	if ar, ok := c.srv.Accounts.(directory.ArchiveResolver); ok {
		return ar
	}
	if ar, ok := c.srv.Auth.(directory.ArchiveResolver); ok {
		return ar
	}
	return nil
}

// openArchive lazily opens the authenticated caller's Online Archive store when
// an active Online Archive is configured for c.user.
func (c *conn) openArchive() (*objectstore.Store, int64, bool) {
	if c.archStore != nil {
		return c.archStore, c.archQuotaKB, true
	}
	ar := c.archiveResolver()
	if ar == nil {
		return nil, 0, false
	}
	info, found, err := ar.GetArchiveInfo(c.user)
	if err != nil {
		c.event(logging.LevelError, "archive.lookup.fail", logging.Fields{"error": err.Error()})
		return nil, 0, false
	}
	if !found || !info.Enabled || info.Maildir == "" {
		return nil, 0, false
	}
	st, err := objectstore.OpenExisting(info.Maildir)
	if err != nil {
		c.event(logging.LevelError, "archive.open.fail", logging.Fields{"error": err.Error()})
		return nil, 0, false
	}
	c.archStore = st
	c.archQuotaKB = info.QuotaKB
	return st, info.QuotaKB, true
}

func (c *conn) selectArchive(tag, name, sub string, examine bool) {
	if sub == "" {
		c.failSelect(tag, "the archive root is not selectable")
		return
	}
	st, _, ok := c.openArchive()
	if !ok {
		c.failSelect(tag, "no such mailbox")
		return
	}
	tree, err := loadFolderTree(st)
	if err != nil {
		c.failSelect(tag, "cannot read archive folder list")
		return
	}
	node, found := tree.resolve(sub)
	if !found {
		c.failSelect(tag, "no such mailbox")
		return
	}
	sel, err := loadMailbox(st, node.info.ID, name)
	if err != nil {
		c.failSelect(tag, "cannot open archive mailbox")
		return
	}
	c.sel = sel
	c.selArchive = true
	c.selPublic = false
	c.selRemotePub = false
	c.selPubRights = 0
	c.state = stateSelected
	c.readOnly = examine
	c.emitSelected(tag, sel, examine)
}

func (c *conn) listArchiveFolders(verb, full string, lsub, onlySpecialUse bool) {
	if onlySpecialUse {
		return
	}
	st, _, ok := c.openArchive()
	if !ok {
		return
	}
	tree, err := loadFolderTree(st)
	if err != nil {
		return
	}
	if !lsub && imapMatch(full, archiveNamespaceRoot) {
		c.untagged(`%s (\HasChildren \Noselect) "%s" %s`, verb, hierarchySep, safeQuoted(archiveNamespaceRoot))
	}
	c.emitArchiveTreeEntries(verb, full, lsub, tree)
}

func (c *conn) emitArchiveTreeEntries(verb, full string, lsub bool, tree *folderTree) {
	for _, n := range tree.nodes {
		if lsub && !n.info.Subscribed {
			continue
		}
		path := archiveNamespacePrefix + n.path
		if !imapMatch(full, path) {
			continue
		}
		attr := `\HasNoChildren`
		if n.hasChildren {
			attr = `\HasChildren`
		}
		c.untagged(`%s (%s) "%s" %s`, verb, attr, hierarchySep, safeQuoted(path))
	}
}

func (c *conn) statusArchive(tag, name, sub string, items []string) {
	if sub == "" {
		c.no(tag, "the archive root is not a mailbox")
		return
	}
	st, _, ok := c.openArchive()
	if !ok {
		c.no(tag, "no such mailbox")
		return
	}
	tree, err := loadFolderTree(st)
	if err != nil {
		c.no(tag, "cannot read archive folder list")
		return
	}
	node, found := tree.resolve(sub)
	if !found {
		c.no(tag, "no such mailbox")
		return
	}
	msgs, err := st.ListMessages(node.info.ID)
	if err != nil {
		c.no(tag, "cannot read archive mailbox")
		return
	}
	meta, err := c.readStatusMeta(st, node.info.ID)
	if err != nil {
		c.no(tag, "cannot read archive mailbox")
		return
	}
	c.untagged("STATUS %s (%s)", safeQuoted(name), statusParts(items, msgs, meta.uidValidity, meta.uidNext, meta.highModSeq))
	c.ok(tag, "STATUS completed")
}

func (c *conn) cmdCreateArchive(tag, sub string) {
	st, _, ok := c.openArchive()
	if !ok {
		c.no(tag, "online archive is not enabled")
		return
	}
	if sub == "" {
		c.no(tag, "cannot create archive root")
		return
	}
	if strings.EqualFold(sub, inboxName) {
		c.no(tag, "INBOX already exists")
		return
	}
	tree, err := loadFolderTree(st)
	if err != nil {
		c.no(tag, "cannot read archive folder list")
		return
	}
	if tree.has(sub) {
		c.no(tag, "mailbox already exists")
		return
	}
	if err := c.createMailboxInStore(st, tree, sub); err != nil {
		c.no(tag, "cannot create archive mailbox")
		return
	}
	c.ok(tag, "CREATE completed")
}

func (c *conn) cmdDeleteArchive(tag, sub string) {
	st, _, ok := c.openArchive()
	if !ok {
		c.no(tag, "online archive is not enabled")
		return
	}
	if sub == "" || strings.EqualFold(sub, inboxName) {
		c.no(tag, "cannot delete archive root or INBOX")
		return
	}
	tree, err := loadFolderTree(st)
	if err != nil {
		c.no(tag, "cannot read archive folder list")
		return
	}
	node, found := tree.resolve(sub)
	if !found {
		c.no(tag, "no such mailbox")
		return
	}
	if err := st.DeleteFolder(node.info.ID); err != nil {
		c.no(tag, "cannot delete archive mailbox")
		return
	}
	c.ok(tag, "DELETE completed")
}

func (c *conn) cmdRenameArchive(tag, from, to string) {
	st, _, ok := c.openArchive()
	if !ok {
		c.no(tag, "online archive is not enabled")
		return
	}
	fromSub, fromArch := isArchiveName(from)
	toSub, toArch := isArchiveName(to)
	if !fromArch || !toArch || fromSub == "" || toSub == "" {
		c.no(tag, "[NOPERM] cannot rename across namespaces")
		return
	}
	if strings.EqualFold(fromSub, inboxName) {
		c.no(tag, "renaming INBOX is not supported")
		return
	}
	tree, err := loadFolderTree(st)
	if err != nil {
		c.no(tag, "cannot read archive folder list")
		return
	}
	if refusal := c.renameFolderInStore(st, tree, fromSub, toSub); refusal != "" {
		c.no(tag, refusal)
		return
	}
	c.ok(tag, "RENAME completed")
}

func (c *conn) resolveArchiveDest(sub string) (*objectstore.Store, int64, bool, string) {
	if sub == "" {
		return nil, 0, false, "the archive root is not a mailbox"
	}
	st, _, ok := c.openArchive()
	if !ok {
		return nil, 0, false, "online archive is not enabled"
	}
	tree, err := loadFolderTree(st)
	if err != nil {
		return nil, 0, false, "cannot read archive folder list"
	}
	node, found := tree.resolve(sub)
	if !found {
		return nil, 0, false, "[TRYCREATE] no such mailbox"
	}
	return st, node.info.ID, true, ""
}

func (c *conn) refuseArchiveOverQuota(tag string, st *objectstore.Store) bool {
	if c.archQuotaKB <= 0 {
		return false
	}
	used, err := st.MailboxSize()
	if err != nil {
		c.quotaReadFailed(err)
		c.no(tag, "cannot read the archive quota")
		return true
	}
	if used > c.archQuotaKB*1024 {
		c.no(tag, "[OVERQUOTA] archive mailbox is over its quota")
		return true
	}
	return false
}

func (c *conn) destQuotaBytesForAppend(tgt appendTarget) (int64, error) {
	if tgt.isArchive {
		return c.archQuotaKB * 1024, nil
	}
	q, err := tgt.st.GetQuota()
	if err != nil {
		return 0, err
	}
	return int64(q.ReceiveKB) * 1024, nil
}

func (c *conn) checkStoreQuotaForSize(tgt appendTarget, addBytes int64) error {
	limit, err := c.destQuotaBytesForAppend(tgt)
	if err != nil {
		return err
	}
	if limit <= 0 {
		return nil
	}
	used, err := tgt.st.MailboxSize()
	if err != nil {
		return err
	}
	if used+addBytes > limit {
		return objectstore.ErrQuotaExceeded
	}
	return nil
}

func (c *conn) copyCrossStoreMessage(tgt appendTarget, msg objectstore.MessageInfo) (objectstore.MessageInfo, error) {
	if err := c.checkStoreQuotaForSize(tgt, msg.Size); err != nil {
		return objectstore.MessageInfo{}, err
	}
	return objectstore.CopyMessageCrossStore(c.curStore(), tgt.st, c.sel.id, msg.ID, tgt.fid)
}

func (c *conn) writeArchiveQuota(root string) bool {
	st, quotaKB, ok := c.openArchive()
	if !ok {
		return false
	}
	used, err := st.MailboxSize()
	if err != nil {
		c.quotaReadFailed(err)
		return false
	}
	if quotaKB <= 0 {
		c.untagged("QUOTA %s ()", safeQuoted(root))
		return true
	}
	c.untagged("QUOTA %s (STORAGE %d %d)", safeQuoted(root), used/1024, quotaKB)
	return true
}

func copyTargetErrText(err error, fallback string) string {
	if errors.Is(err, objectstore.ErrQuotaExceeded) {
		return "[OVERQUOTA] mailbox is over its quota"
	}
	return fallback
}
