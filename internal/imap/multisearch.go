package imap

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
)

const maxMultiSearchMailboxes = 500

type mboxFilterKind uint8

const (
	filterSelected mboxFilterKind = iota
	filterSelectedDelayed
	filterPersonal
	filterInboxes
	filterSubscribed
	filterSubtree
	filterSubtreeOne
	filterMailboxes
)

type mboxFilter struct {
	kind  mboxFilterKind
	names []string
}

type multiSearchTarget struct {
	storeKey    string
	st          *objectstore.Store
	folderID    int64
	path        string
	remotePub   bool
	remoteNode  int
	remoteDom   string
	hidePrivate bool
	readable    bool
}

func (c *conn) getMessageRawFromTarget(tgt *searchTarget, uid uint32) ([]byte, error) {
	if tgt.remotePub {
		resp, err := c.remotePublicCall(tgt.remoteNode, podbridge.PublicFolderReq{
			Op: "get_raw", Domain: tgt.remoteDom, Caller: c.user, FID: tgt.folderID, UID: uid,
		})
		if err != nil || !resp.Exists {
			return nil, errors.New("remote message unavailable")
		}
		return base64.StdEncoding.DecodeString(resp.RawB64)
	}
	return tgt.st.GetMessageRaw(tgt.folderID, uid)
}

// cmdESearch handles RFC 7377 MULTISEARCH ESEARCH (and UID ESEARCH).
func (c *conn) cmdESearch(tag string, args []token) {
	if c.state == stateNotAuth {
		c.no(tag, "must authenticate first")
		return
	}
	cur := &tokenCursor{toks: args}
	filters, onlySelected, hasSelected, err := c.parseESearchSourceOpts(cur)
	if err != nil {
		c.bad(tag, err.Error())
		return
	}
	if hasSelected && c.state != stateSelected {
		c.bad(tag, "selected source requires a selected mailbox")
		return
	}
	ro, rawKeys, m, ok := c.parseESearchTail(tag, cur, onlySelected)
	if !ok {
		return
	}
	targets := c.resolveFilterMailboxes(filters, true)
	if len(targets) > maxMultiSearchMailboxes {
		c.no(tag, "[LIMIT] too many mailboxes to search")
		return
	}
	pr := newProgressReporter(c, tag, len(targets))
	for i := range targets {
		pr.tick(i)
		c.runOneMultiSearch(tag, targets[i], rawKeys, m, ro, onlySelected)
	}
	c.ok(tag, "ESEARCH completed")
}

func (c *conn) parseESearchTail(tag string, cur *tokenCursor, onlySelected bool) (searchReturnOpts, []token, matcher, bool) {
	ro, err := parseReturnOpts(cur)
	if err != nil {
		c.bad(tag, err.Error())
		return searchReturnOpts{}, nil, nil, false
	}
	if !ro.present {
		// RFC 7377 §2.1: absent RETURN implies ALL.
		ro.all = true
	}
	if ro.save && !onlySelected {
		c.bad(tag, "SAVE requires selected as the sole mailbox")
		return searchReturnOpts{}, nil, nil, false
	}
	if csStatus, csMsg := c.consumeSearchCharset(cur); csMsg != "" {
		if csStatus == "NO" {
			c.no(tag, csMsg)
		} else {
			c.bad(tag, csMsg)
		}
		return searchReturnOpts{}, nil, nil, false
	}
	rawKeys := cur.toks[cur.i:]
	m, err := parseSearchKeysMode(cur, c.uidOnly)
	if err != nil {
		c.replySearchParseErr(tag, err, "invalid SEARCH criteria")
		return searchReturnOpts{}, nil, nil, false
	}
	return ro, rawKeys, m, true
}

func (c *conn) parseESearchSourceOpts(cur *tokenCursor) (filters []mboxFilter, onlySelected, hasSelected bool, err error) {
	tok, ok := cur.peek()
	if !ok || !tok.isAtom("IN") {
		return []mboxFilter{{kind: filterSelected}}, true, true, nil
	}
	cur.next() // IN
	open, ok := cur.next()
	if !ok || open.kind != tLParen {
		return nil, false, false, fmt.Errorf("%w: IN requires a parenthesized source list", errProtocol)
	}
	filters, err = c.readESearchFilterList(cur)
	if err != nil {
		return nil, false, false, err
	}
	onlySelected, hasSelected = classifySelectedFilters(filters)
	return filters, onlySelected, hasSelected, nil
}

func (c *conn) readESearchFilterList(cur *tokenCursor) ([]mboxFilter, error) {
	var filters []mboxFilter
	for {
		tok, ok := cur.peek()
		if !ok {
			return nil, fmt.Errorf("%w: unterminated IN list", errProtocol)
		}
		if tok.kind == tRParen {
			cur.next()
			if len(filters) == 0 {
				return nil, fmt.Errorf("%w: empty IN source list", errProtocol)
			}
			return filters, nil
		}
		if tok.kind == tLParen {
			return nil, fmt.Errorf("%w: unsupported ESEARCH scope options", errProtocol)
		}
		f, err := c.parseFilterMailbox(cur, true)
		if err != nil {
			return nil, err
		}
		if f.kind == filterSelectedDelayed {
			return nil, fmt.Errorf("%w: selected-delayed is not valid in ESEARCH", errProtocol)
		}
		filters = append(filters, f)
	}
}

func classifySelectedFilters(filters []mboxFilter) (onlySelected, hasSelected bool) {
	onlySelected = len(filters) > 0
	for i := range filters {
		if filters[i].kind == filterSelected {
			hasSelected = true
		} else {
			onlySelected = false
		}
	}
	return onlySelected, hasSelected
}

func (c *conn) parseFilterMailbox(cur *tokenCursor, allowSubtreeOne bool) (mboxFilter, error) {
	tok, ok := cur.next()
	if !ok {
		return mboxFilter{}, fmt.Errorf("%w: missing mailbox specifier", errProtocol)
	}
	name, ok := tok.str()
	if !ok {
		return mboxFilter{}, fmt.Errorf("%w: invalid mailbox specifier", errProtocol)
	}
	if kind, simple := simpleFilterKind(strings.ToUpper(name)); simple {
		return mboxFilter{kind: kind}, nil
	}
	return c.parseNamedFilterMailbox(cur, strings.ToUpper(name), allowSubtreeOne)
}

func simpleFilterKind(upper string) (mboxFilterKind, bool) {
	switch upper {
	case "SELECTED":
		return filterSelected, true
	case "SELECTED-DELAYED":
		return filterSelectedDelayed, true
	case "PERSONAL":
		return filterPersonal, true
	case "INBOXES":
		return filterInboxes, true
	case "SUBSCRIBED":
		return filterSubscribed, true
	}
	return 0, false
}

func (c *conn) parseNamedFilterMailbox(cur *tokenCursor, upper string, allowSubtreeOne bool) (mboxFilter, error) {
	var kind mboxFilterKind
	switch upper {
	case "SUBTREE":
		kind = filterSubtree
	case "MAILBOXES":
		kind = filterMailboxes
	case "SUBTREE-ONE":
		if !allowSubtreeOne {
			return mboxFilter{}, fmt.Errorf("%w: subtree-one is not valid here", errProtocol)
		}
		kind = filterSubtreeOne
	default:
		return mboxFilter{}, fmt.Errorf("%w: unknown mailbox specifier %q", errProtocol, upper)
	}
	names, err := c.parseOneOrMoreMailboxes(cur)
	if err != nil {
		return mboxFilter{}, err
	}
	return mboxFilter{kind: kind, names: names}, nil
}

func (c *conn) parseOneOrMoreMailboxes(cur *tokenCursor) ([]string, error) {
	next, ok := cur.peek()
	if !ok {
		return nil, fmt.Errorf("%w: missing mailbox name", errProtocol)
	}
	if next.kind != tLParen {
		name, err := c.readDecodedMailboxToken(cur)
		if err != nil {
			return nil, err
		}
		return []string{name}, nil
	}
	cur.next()
	var names []string
	for {
		tok, ok := cur.peek()
		if !ok {
			return nil, fmt.Errorf("%w: unterminated mailbox list", errProtocol)
		}
		if tok.kind == tRParen {
			cur.next()
			if len(names) == 0 {
				return nil, fmt.Errorf("%w: empty mailbox list", errProtocol)
			}
			return names, nil
		}
		name, err := c.readDecodedMailboxToken(cur)
		if err != nil {
			return nil, err
		}
		names = append(names, name)
	}
}

func (c *conn) readDecodedMailboxToken(cur *tokenCursor) (string, error) {
	tok, ok := cur.next()
	if !ok {
		return "", fmt.Errorf("%w: missing mailbox name", errProtocol)
	}
	raw, ok := tok.str()
	if !ok {
		return "", fmt.Errorf("%w: invalid mailbox name", errProtocol)
	}
	name, decOK := c.decodeMailboxName(raw)
	if !decOK {
		return "", fmt.Errorf("%w: invalid mailbox encoding", errProtocol)
	}
	return name, nil
}

func (c *conn) resolveFilterMailboxes(filters []mboxFilter, requireRead bool) []multiSearchTarget {
	seen := make(map[string]bool)
	var out []multiSearchTarget
	add := func(t multiSearchTarget) {
		if requireRead && !t.readable {
			return
		}
		key := t.storeKey + ":" + strconv.FormatInt(t.folderID, 10)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, t)
	}
	for i := range filters {
		c.collectFilterTargets(filters[i], add)
	}
	return out
}

func (c *conn) collectFilterTargets(f mboxFilter, add func(multiSearchTarget)) {
	switch f.kind {
	case filterSelected, filterSelectedDelayed:
		c.collectSelectedTarget(add)
	case filterPersonal, filterInboxes:
		c.collectPersonalTargets(false, add)
	case filterSubscribed:
		c.collectPersonalTargets(true, add)
	case filterMailboxes:
		for _, name := range f.names {
			if t, ok := c.resolveNamedMultiTarget(name); ok {
				add(t)
			}
		}
	case filterSubtree, filterSubtreeOne:
		c.collectSubtreeTargets(f.names, f.kind == filterSubtree, add)
	}
}

func (c *conn) collectSelectedTarget(add func(multiSearchTarget)) {
	if c.state != stateSelected || c.sel == nil {
		return
	}
	var storeKey string
	var st *objectstore.Store
	if !c.selRemotePub {
		st = c.curStore()
		storeKey = st.Dir()
	} else {
		storeKey = fmt.Sprintf("rpub:%d:%s", c.remotePubNode, c.remotePubDom)
	}
	add(multiSearchTarget{
		storeKey:    storeKey,
		st:          st,
		folderID:    c.sel.id,
		path:        c.sel.path,
		remotePub:   c.selRemotePub,
		remoteNode:  c.remotePubNode,
		remoteDom:   c.remotePubDom,
		hidePrivate: c.selSharedHidePrivate,
		readable:    true,
	})
}

func (c *conn) collectPersonalTargets(subscribedOnly bool, add func(multiSearchTarget)) {
	c.collectStoreFolders(c.st, "", subscribedOnly, add)
	if archSt, _, ok := c.openArchive(); ok {
		c.collectStoreFolders(archSt, archiveNamespacePrefix, subscribedOnly, add)
	}
}

func (c *conn) collectStoreFolders(st *objectstore.Store, prefix string, subscribedOnly bool, add func(multiSearchTarget)) {
	if st == nil {
		return
	}
	tree, err := loadFolderTree(st)
	if err != nil {
		return
	}
	for _, n := range tree.nodes {
		if subscribedOnly && !n.info.Subscribed {
			continue
		}
		add(multiSearchTarget{
			storeKey: st.Dir(),
			st:       st,
			folderID: n.info.ID,
			path:     prefix + n.path,
			readable: true,
		})
	}
}

func (c *conn) collectSubtreeTargets(names []string, deep bool, add func(multiSearchTarget)) {
	for _, rawName := range names {
		base, ok := c.resolveNamedMultiTarget(rawName)
		if !ok {
			continue
		}
		add(base)
		if base.remotePub || base.st == nil {
			continue
		}
		c.walkStoreSubtree(base, deep, add)
	}
}

func (c *conn) walkStoreSubtree(base multiSearchTarget, deep bool, add func(multiSearchTarget)) {
	tree, err := loadFolderTree(base.st)
	if err != nil {
		return
	}
	rootNode, ok := tree.byID[base.folderID]
	if !ok {
		return
	}
	prefix := strings.TrimSuffix(base.path, rootNode.path)
	rootPrefix := rootNode.path + hierarchySep
	for _, n := range tree.nodes {
		if n.info.ID == rootNode.info.ID || !strings.HasPrefix(n.path, rootPrefix) {
			continue
		}
		rel := strings.TrimPrefix(n.path, rootPrefix)
		if !deep && strings.Contains(rel, hierarchySep) {
			continue
		}
		readable, visible := c.multiTargetRights(base.st, n.info.ID, base.path, prefix+n.path)
		if !visible {
			continue
		}
		add(multiSearchTarget{
			storeKey:    base.storeKey,
			st:          base.st,
			folderID:    n.info.ID,
			path:        prefix + n.path,
			hidePrivate: base.hidePrivate,
			readable:    readable,
		})
	}
}

func (c *conn) multiTargetRights(st *objectstore.Store, fid int64, basePath, fullPath string) (readable, visible bool) {
	_, isPub := isPublicName(basePath)
	_, _, isOther := parseOtherUsersName(basePath)
	if !isPub && !isOther {
		return true, true
	}
	if isOther {
		if isMail, err := st.IsMailFolder(fid); err != nil || !isMail {
			return false, false
		}
	}
	rights, err := st.ResolvePermission(fid, c.user)
	if err != nil {
		return false, false
	}
	return rights&mapi.FrightsReadAny != 0, rights&mapi.FrightsVisible != 0
}

func (c *conn) resolveNamedMultiTarget(name string) (multiSearchTarget, bool) {
	if sub, isPub := isPublicName(name); isPub {
		return c.resolvePublicMultiTarget(name, sub)
	}
	if sub, isArch := isArchiveName(name); isArch {
		return c.resolveArchiveMultiTarget(name, sub)
	}
	if owner, sub, isOther := parseOtherUsersName(name); isOther {
		return c.resolveOtherUserMultiTarget(name, owner, sub)
	}
	return c.resolveOwnMultiTarget(name)
}

func (c *conn) resolveOwnMultiTarget(name string) (multiSearchTarget, bool) {
	tree, err := loadFolderTree(c.st)
	if err != nil {
		return multiSearchTarget{}, false
	}
	node, found := tree.resolve(name)
	if !found {
		return multiSearchTarget{}, false
	}
	return multiSearchTarget{storeKey: c.st.Dir(), st: c.st, folderID: node.info.ID, path: node.path, readable: true}, true
}

func (c *conn) resolveArchiveMultiTarget(fullName, sub string) (multiSearchTarget, bool) {
	if sub == "" {
		return multiSearchTarget{}, false
	}
	st, _, ok := c.openArchive()
	if !ok {
		return multiSearchTarget{}, false
	}
	tree, err := loadFolderTree(st)
	if err != nil {
		return multiSearchTarget{}, false
	}
	node, found := tree.resolve(sub)
	if !found {
		return multiSearchTarget{}, false
	}
	return multiSearchTarget{storeKey: st.Dir(), st: st, folderID: node.info.ID, path: archiveNamespacePrefix + node.path, readable: true}, true
}

func (c *conn) resolveOtherUserMultiTarget(fullName, owner, sub string) (multiSearchTarget, bool) {
	st, f, ok := c.resolveOtherUserFolder(owner, sub)
	if !ok {
		return multiSearchTarget{}, false
	}
	return multiSearchTarget{
		storeKey:    st.Dir(),
		st:          st,
		folderID:    f.node.info.ID,
		path:        fullName,
		hidePrivate: c.shouldHidePrivate(st),
		readable:    f.rights&mapi.FrightsReadAny != 0,
	}, true
}

func (c *conn) resolvePublicMultiTarget(fullName, sub string) (multiSearchTarget, bool) {
	if sub == "" {
		return multiSearchTarget{}, false
	}
	if nodeID, domain, remote := c.remotePubNodeID(); remote {
		m := c.findRemotePublicFolder(nodeID, domain, sub)
		if m == nil {
			return multiSearchTarget{}, false
		}
		return multiSearchTarget{
			storeKey:   fmt.Sprintf("rpub:%d:%s", nodeID, domain),
			folderID:   m.info.ID,
			path:       fullName,
			remotePub:  true,
			remoteNode: nodeID,
			remoteDom:  domain,
			readable:   m.rights&mapi.FrightsReadAny != 0,
		}, true
	}
	m := c.resolvePublicFolder(sub)
	if m == nil {
		return multiSearchTarget{}, false
	}
	return multiSearchTarget{
		storeKey: c.pubStore.Dir(),
		st:       c.pubStore,
		folderID: m.info.ID,
		path:     fullName,
		readable: m.rights&mapi.FrightsReadAny != 0,
	}, true
}

func (c *conn) runOneMultiSearch(tag string, t multiSearchTarget, rawKeys []token, m matcher, ro searchReturnOpts, saveAllowed bool) {
	stgt, ok := c.loadSearchTarget(t)
	if !ok {
		return
	}
	candIDs := c.searchFTSCandidateIDsInTarget(stgt, rawKeys)
	results := c.searchMatchesInTarget(tag, stgt, m, true, candIDs)
	if ro.save && saveAllowed {
		c.saveSearchResults(results, true, ro)
	}
	// RFC 7377 §2.1: omit untagged ESEARCH for mailboxes with zero matches.
	if len(results) == 0 || !ro.hasOutput() {
		return
	}
	c.writeESearchMulti(tag, t.path, stgt.uidValidity, ro, results)
}

func (c *conn) loadSearchTarget(t multiSearchTarget) (*searchTarget, bool) {
	if t.remotePub {
		mb, err := c.loadRemotePublicMailbox(t.remoteNode, t.remoteDom, t.folderID, t.path)
		if err != nil {
			return nil, false
		}
		return &searchTarget{
			folderID:    t.folderID,
			path:        t.path,
			uidValidity: mb.uidValidity,
			msgs:        mb.msgs,
			remotePub:   true,
			remoteNode:  t.remoteNode,
			remoteDom:   t.remoteDom,
		}, true
	}
	mb, err := loadMailbox(t.st, t.folderID, t.path)
	if err != nil {
		return nil, false
	}
	if t.hidePrivate {
		mb.msgs = filterOtherUserMessages(t.st, mb.msgs, true)
	}
	return &searchTarget{
		st:          t.st,
		folderID:    t.folderID,
		path:        t.path,
		uidValidity: mb.uidValidity,
		msgs:        mb.msgs,
	}, true
}

func (c *conn) writeESearchMulti(tag, mboxPath string, uidv uint32, ro searchReturnOpts, results []uint32) {
	b := fmt.Appendf(nil, "ESEARCH (TAG %s MAILBOX %s UIDVALIDITY %d) UID", safeQuoted(tag), c.wireMailbox(mboxPath), uidv)
	if ro.count {
		b = fmt.Appendf(b, " COUNT %d", len(results))
	}
	if ro.min {
		b = fmt.Appendf(b, " MIN %d", results[0])
	}
	if ro.max {
		b = fmt.Appendf(b, " MAX %d", results[len(results)-1])
	}
	if ro.all {
		b = fmt.Appendf(b, " ALL %s", esearchSet(results))
	}
	if ro.hasPartial {
		part := slicePartial(results, ro.partial)
		if len(part) == 0 {
			b = fmt.Appendf(b, " PARTIAL (%s NIL)", ro.partial.raw)
		} else {
			b = fmt.Appendf(b, " PARTIAL (%s %s)", ro.partial.raw, esearchSet(part))
		}
	}
	c.untagged("%s", b)
}
