package imap

import (
	"fmt"
	"strings"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
)

type listQuery struct {
	lsub          bool
	extended      bool
	selSubscribed bool
	selRemote     bool
	selSpecialUse bool
	selRecursive  bool
	retSubscribed bool
	retChildren   bool
	retSpecialUse bool
	retStatus     bool
	retMyRights   bool
	statusItems   []string
	ref           string
	patterns      []string
}

type listCandidate struct {
	path          string
	hasChildren   bool
	noSelect      bool
	subscribed    bool
	specialUse    string
	childInfo     []string
	matchedDirect bool
	statusFn      func([]string) (string, bool)
	myRightsFn    func() (string, bool)
}

func (c *conn) handleListCommand(tag string, args []token, lsub bool) {
	verb := "LIST"
	if lsub {
		verb = "LSUB"
	}
	if c.state == stateNotAuth {
		c.no(tag, "must authenticate first")
		return
	}
	q, err := c.parseListQuery(args, lsub)
	if err != nil {
		c.bad(tag, err.Error())
		return
	}
	if !q.extended && len(q.patterns) == 1 && q.patterns[0] == "" {
		c.untagged(`%s (\Noselect) "%s" ""`, verb, hierarchySep)
		c.ok(tag, verb+" completed")
		return
	}
	entries := c.collectListEntries(q)
	results := filterListEntries(entries, q)
	c.emitListResults(verb, q, results)
	c.ok(tag, verb+" completed")
}

func (c *conn) parseListQuery(args []token, lsub bool) (listQuery, error) {
	cur := &tokenCursor{toks: args}
	q := listQuery{lsub: lsub}
	if !lsub {
		if err := parseListSelectOpts(cur, &q); err != nil {
			return listQuery{}, err
		}
	}
	ref, err := c.parseListRef(cur)
	if err != nil {
		return listQuery{}, err
	}
	q.ref = ref
	if err := c.parseListPatterns(cur, &q); err != nil {
		return listQuery{}, err
	}
	if !lsub && !cur.empty() {
		if err := parseListReturnOpts(cur, &q); err != nil {
			return listQuery{}, err
		}
	}
	return finalizeListQuery(q)
}

func (c *conn) parseListRef(cur *tokenCursor) (string, error) {
	refTok, ok := cur.next()
	if !ok {
		return "", fmt.Errorf("%w: reference and pattern required", errProtocol)
	}
	rawRef, ok := refTok.str()
	if !ok {
		return "", fmt.Errorf("%w: invalid reference", errProtocol)
	}
	ref, ok := c.decodePattern(rawRef)
	if !ok {
		return "", fmt.Errorf("%w: invalid reference encoding", errProtocol)
	}
	return ref, nil
}

func finalizeListQuery(q listQuery) (listQuery, error) {
	if q.selRecursive && !q.selSubscribed {
		return listQuery{}, fmt.Errorf("%w: RECURSIVEMATCH requires a base selection option", errProtocol)
	}
	if q.selSubscribed {
		q.retSubscribed = true
	}
	if q.selSpecialUse {
		q.retSpecialUse = true
	}
	return q, nil
}

func parseListSelectOpts(cur *tokenCursor, q *listQuery) error {
	peek, ok := cur.peek()
	if !ok || peek.kind != tLParen {
		return nil
	}
	q.extended = true
	cur.next()
	for {
		tok, ok := cur.next()
		if !ok {
			return fmt.Errorf("%w: unterminated LIST selection options", errProtocol)
		}
		if tok.kind == tRParen {
			return nil
		}
		if err := applyListSelectOpt(tok.val, q); err != nil {
			return err
		}
	}
}

func applyListSelectOpt(opt string, q *listQuery) error {
	switch strings.ToUpper(opt) {
	case "SUBSCRIBED":
		q.selSubscribed = true
	case "REMOTE":
		q.selRemote = true
	case "SPECIAL-USE":
		q.selSpecialUse = true
	case "RECURSIVEMATCH":
		q.selRecursive = true
	default:
		return fmt.Errorf("%w: unsupported LIST selection option %q", errProtocol, opt)
	}
	return nil
}

func (c *conn) parseListPatterns(cur *tokenCursor, q *listQuery) error {
	next, ok := cur.peek()
	if !ok {
		return fmt.Errorf("%w: LIST requires a pattern", errProtocol)
	}
	if next.kind != tLParen {
		cur.next()
		rawPat, isStr := next.str()
		if !isStr {
			return fmt.Errorf("%w: invalid LIST pattern", errProtocol)
		}
		pat, decOK := c.decodePattern(rawPat)
		if !decOK {
			return fmt.Errorf("%w: invalid pattern encoding", errProtocol)
		}
		q.patterns = []string{pat}
		return nil
	}
	q.extended = true
	cur.next()
	return c.consumePatternList(cur, q)
}

func (c *conn) consumePatternList(cur *tokenCursor, q *listQuery) error {
	for {
		tok, ok := cur.next()
		if !ok {
			return fmt.Errorf("%w: unterminated pattern list", errProtocol)
		}
		if tok.kind == tRParen {
			if len(q.patterns) == 0 {
				return fmt.Errorf("%w: empty pattern list", errProtocol)
			}
			return nil
		}
		rawPat, isStr := tok.str()
		if !isStr {
			return fmt.Errorf("%w: invalid pattern token", errProtocol)
		}
		pat, decOK := c.decodePattern(rawPat)
		if !decOK {
			return fmt.Errorf("%w: invalid pattern encoding", errProtocol)
		}
		q.patterns = append(q.patterns, pat)
	}
}

func parseListReturnOpts(cur *tokenCursor, q *listQuery) error {
	q.extended = true
	retTok, ok := cur.next()
	if !ok || !retTok.isAtom("RETURN") {
		return fmt.Errorf("%w: expected RETURN", errProtocol)
	}
	open, ok := cur.next()
	if !ok || open.kind != tLParen {
		return fmt.Errorf("%w: RETURN requires option list", errProtocol)
	}
	for {
		tok, ok := cur.next()
		if !ok {
			return fmt.Errorf("%w: unterminated RETURN list", errProtocol)
		}
		if tok.kind == tRParen {
			break
		}
		if err := applyListReturnOpt(cur, tok, q); err != nil {
			return err
		}
	}
	if !cur.empty() {
		return fmt.Errorf("%w: trailing arguments after RETURN", errProtocol)
	}
	return nil
}

func applyListReturnOpt(cur *tokenCursor, tok token, q *listQuery) error {
	switch strings.ToUpper(tok.val) {
	case "SUBSCRIBED":
		q.retSubscribed = true
	case "CHILDREN":
		q.retChildren = true
	case "SPECIAL-USE":
		q.retSpecialUse = true
	case "MYRIGHTS":
		q.retMyRights = true
	case "STATUS":
		return parseListReturnStatus(cur, q)
	default:
		return fmt.Errorf("%w: unsupported RETURN option %q", errProtocol, tok.val)
	}
	return nil
}

func parseListReturnStatus(cur *tokenCursor, q *listQuery) error {
	open, ok := cur.next()
	if !ok || open.kind != tLParen {
		return fmt.Errorf("%w: RETURN STATUS requires item list", errProtocol)
	}
	var items []string
	for {
		tok, ok := cur.next()
		if !ok {
			return fmt.Errorf("%w: unterminated RETURN STATUS list", errProtocol)
		}
		if tok.kind == tRParen {
			break
		}
		if !isValidStatusItem(tok.val) {
			return fmt.Errorf("%w: invalid STATUS item %q", errProtocol, tok.val)
		}
		items = append(items, tok.val)
	}
	if len(items) == 0 {
		return fmt.Errorf("%w: empty RETURN STATUS list", errProtocol)
	}
	q.retStatus = true
	q.statusItems = items
	return nil
}

func (c *conn) collectListEntries(q listQuery) []listCandidate {
	var all []listCandidate
	all = append(all, c.ownListCandidates()...)
	if !q.selSpecialUse {
		all = append(all, c.archiveListCandidates()...)
		all = append(all, c.otherUserListCandidates()...)
		all = append(all, c.publicListCandidates()...)
	}
	return all
}

func (c *conn) ownListCandidates() []listCandidate {
	tree, err := loadFolderTree(c.st)
	if err != nil {
		return nil
	}
	out := make([]listCandidate, 0, len(tree.nodes))
	for _, n := range tree.nodes {
		folderID := n.info.ID
		out = append(out, listCandidate{
			path:        n.path,
			hasChildren: n.hasChildren,
			subscribed:  n.info.Subscribed,
			specialUse:  specialUse(folderID),
			statusFn:    c.storeStatusFunc(c.st, folderID, false),
			myRightsFn:  constRightsFn(mapi.RightsAll),
		})
	}
	return out
}

func (c *conn) archiveListCandidates() []listCandidate {
	st, _, ok := c.openArchive()
	if !ok {
		return nil
	}
	tree, err := loadFolderTree(st)
	if err != nil {
		return nil
	}
	out := []listCandidate{{
		path:        archiveNamespaceRoot,
		hasChildren: len(tree.nodes) > 0,
		noSelect:    true,
	}}
	for _, n := range tree.nodes {
		folderID := n.info.ID
		out = append(out, listCandidate{
			path:        archiveNamespacePrefix + n.path,
			hasChildren: n.hasChildren,
			subscribed:  n.info.Subscribed,
			statusFn:    c.storeStatusFunc(st, folderID, false),
			myRightsFn:  constRightsFn(mapi.RightsAll),
		})
	}
	return out
}

func (c *conn) otherUserListCandidates() []listCandidate {
	entries := c.accessibleOtherUsers()
	if len(entries) == 0 {
		return nil
	}
	out := []listCandidate{{
		path:        otherUsersRoot,
		hasChildren: true,
		noSelect:    true,
	}}
	for _, entry := range entries {
		out = append(out, c.buildOneOtherUserCandidates(entry)...)
	}
	return out
}

func (c *conn) buildOneOtherUserCandidates(entry otherUserEntry) []listCandidate {
	ownerPrefix := otherUsersPrefix + entry.owner
	out := []listCandidate{{
		path:        ownerPrefix,
		hasChildren: len(entry.folders) > 0,
		noSelect:    true,
	}}
	hasChild := make(map[int64]bool, len(entry.folders))
	for _, f := range entry.folders {
		if f.node.info.ParentID != nil {
			hasChild[*f.node.info.ParentID] = true
		}
	}
	for _, f := range entry.folders {
		var statusFn func([]string) (string, bool)
		if f.rights&mapi.FrightsReadAny != 0 {
			statusFn = c.storeStatusFunc(entry.store, f.node.info.ID, entry.hidePrivate)
		}
		out = append(out, listCandidate{
			path:        ownerPrefix + hierarchySep + f.node.path,
			hasChildren: hasChild[f.node.info.ID],
			noSelect:    f.rights&mapi.FrightsReadAny == 0,
			statusFn:    statusFn,
			myRightsFn:  constRightsFn(f.rights),
		})
	}
	return out
}

func (c *conn) publicListCandidates() []listCandidate {
	if nodeID, domain, remote := c.remotePubNodeID(); remote {
		return c.remotePublicListCandidates(nodeID, domain)
	}
	st, ok := c.openPub()
	if !ok {
		return nil
	}
	all, err := st.ListFolders()
	if err != nil {
		return nil
	}
	paths := publicFolderPaths(all)
	visible := c.visiblePublicFolders(st, all)
	return c.buildPublicCandidates(visible, paths, func(f objectstore.FolderInfo) (func([]string) (string, bool), func() (string, bool)) {
		rights, err := st.ResolvePermission(f.ID, c.user)
		if err != nil {
			return nil, nil
		}
		var statusFn func([]string) (string, bool)
		if rights&mapi.FrightsReadAny != 0 {
			statusFn = c.storeStatusFunc(st, f.ID, false)
		}
		return statusFn, constRightsFn(rights)
	})
}

func (c *conn) remotePublicListCandidates(nodeID int, domain string) []listCandidate {
	resp, err := c.remotePublicCall(nodeID, podbridge.PublicFolderReq{
		Op: "visible", Domain: domain, Caller: c.user,
	})
	if err != nil || len(resp.Folders) == 0 {
		return nil
	}
	paths := remotePublicFolderPaths(resp.Folders)
	rightsByID := make(map[int64]uint32, len(resp.Folders))
	infos := make([]objectstore.FolderInfo, len(resp.Folders))
	for i, f := range resp.Folders {
		infos[i] = objectstore.FolderInfo{ID: f.ID, ParentID: f.ParentID, DisplayName: f.DisplayName}
		rightsByID[f.ID] = f.Rights
	}
	return c.buildPublicCandidates(infos, paths, func(f objectstore.FolderInfo) (func([]string) (string, bool), func() (string, bool)) {
		rights := rightsByID[f.ID]
		var statusFn func([]string) (string, bool)
		if rights&mapi.FrightsReadAny != 0 {
			fid := f.ID
			statusFn = func(items []string) (string, bool) {
				return c.remotePublicStatusString(nodeID, domain, fid, items)
			}
		}
		return statusFn, constRightsFn(rights)
	})
}

func (c *conn) remotePublicStatusString(nodeID int, domain string, fid int64, items []string) (string, bool) {
	msgsResp, err := c.remotePublicCall(nodeID, podbridge.PublicFolderReq{
		Op: "list_msgs", Domain: domain, Caller: c.user, FID: fid,
	})
	if err != nil || !msgsResp.Exists {
		return "", false
	}
	statResp, err := c.remotePublicCall(nodeID, podbridge.PublicFolderReq{
		Op: "status", Domain: domain, Caller: c.user, FID: fid,
	})
	if err != nil || !statResp.Exists {
		return "", false
	}
	d := statusData{
		msgs: mapPublicFolderMsgs(msgsResp.Messages), uidValidity: statResp.UIDValidity,
		uidNext: statResp.UIDNext, highModSeq: statResp.HighestMod,
		mailboxID:   fmt.Sprintf("Fpub_%s_%d", shortScopeHash(domain), fid),
		appendLimit: c.srv.EffectiveLiteralLimit(),
	}
	return statusParts(items, d), true
}

func constRightsFn(rights uint32) func() (string, bool) {
	return func() (string, bool) {
		return rightsToACL(rights), true
	}
}

func (c *conn) buildPublicCandidates(visible []objectstore.FolderInfo, paths map[int64]string, makeFuncs func(objectstore.FolderInfo) (func([]string) (string, bool), func() (string, bool))) []listCandidate {
	if len(visible) == 0 {
		return nil
	}
	hasChild := make(map[int64]bool, len(visible))
	for _, f := range visible {
		if f.ParentID != nil {
			hasChild[*f.ParentID] = true
		}
	}
	out := []listCandidate{{path: publicNamespaceRoot, hasChildren: true, noSelect: true}}
	for _, f := range visible {
		rel := paths[f.ID]
		if rel == "" {
			continue
		}
		statusFn, rightsFn := makeFuncs(f)
		out = append(out, listCandidate{
			path:        publicNamespacePrefix + rel,
			hasChildren: hasChild[f.ID],
			noSelect:    statusFn == nil,
			statusFn:    statusFn,
			myRightsFn:  rightsFn,
		})
	}
	return out
}

func (c *conn) storeStatusFunc(st *objectstore.Store, fid int64, hidePrivate bool) func([]string) (string, bool) {
	return func(items []string) (string, bool) {
		msgs, err := st.ListMessages(fid)
		if err != nil {
			return "", false
		}
		if hidePrivate {
			msgs = filterOtherUserMessages(st, msgs, true)
		}
		meta, err := c.readStatusMeta(st, fid)
		if err != nil {
			return "", false
		}
		d := statusData{
			msgs: msgs, uidValidity: meta.uidValidity, uidNext: meta.uidNext,
			highModSeq: meta.highModSeq, mailboxID: storeMailboxID(st, fid),
			appendLimit: c.srv.EffectiveLiteralLimit(),
		}
		return statusParts(items, d), true
	}
}

func filterListEntries(entries []listCandidate, q listQuery) []listCandidate {
	subscribedAncestors := collectSubscribedAncestors(entries)
	var out []listCandidate
	seen := make(map[string]int, len(entries))
	for _, e := range entries {
		if !matchesAnyListPattern(e.path, q) {
			continue
		}
		direct := entryMatchesSelection(e, q)
		recParent := q.selRecursive && q.selSubscribed && subscribedAncestors[e.path]
		if !direct && !recParent {
			continue
		}
		if idx, exists := seen[e.path]; exists {
			if direct {
				out[idx].matchedDirect = true
			}
			continue
		}
		e.matchedDirect = direct
		if recParent {
			e.childInfo = []string{"SUBSCRIBED"}
		}
		seen[e.path] = len(out)
		out = append(out, e)
	}
	return out
}

func entryMatchesSelection(e listCandidate, q listQuery) bool {
	if (q.lsub || q.selSubscribed) && !e.subscribed {
		return false
	}
	if q.selSpecialUse && e.specialUse == "" {
		return false
	}
	return true
}

func collectSubscribedAncestors(entries []listCandidate) map[string]bool {
	anc := make(map[string]bool)
	for _, e := range entries {
		if !e.subscribed {
			continue
		}
		cur := e.path
		for {
			idx := strings.LastIndex(cur, hierarchySep)
			if idx <= 0 {
				break
			}
			cur = cur[:idx]
			anc[cur] = true
		}
	}
	return anc
}

func matchesAnyListPattern(path string, q listQuery) bool {
	for _, pat := range q.patterns {
		full := q.ref + pat
		if q.extended && full == "" {
			continue
		}
		if imapMatch(full, path) {
			return true
		}
		if path == inboxName && strings.EqualFold(full, inboxName) {
			return true
		}
	}
	return false
}

func (c *conn) emitListResults(verb string, q listQuery, results []listCandidate) {
	for _, e := range results {
		attrs := formatListCandidateAttrs(e, q)
		ext := ""
		if q.extended && len(e.childInfo) > 0 {
			quoted := make([]string, len(e.childInfo))
			for i, ci := range e.childInfo {
				quoted[i] = quoteString(ci)
			}
			ext = fmt.Sprintf(` (("CHILDINFO" (%s)))`, strings.Join(quoted, " "))
		}
		c.untagged(`%s (%s) "%s" %s%s`, verb, attrs, hierarchySep, c.wireMailbox(e.path), ext)
		c.emitListExtras(e, q)
	}
}

func (c *conn) emitListExtras(e listCandidate, q listQuery) {
	if q.retStatus && !e.noSelect && e.matchedDirect && e.statusFn != nil {
		if stStr, ok := e.statusFn(q.statusItems); ok {
			c.untagged("STATUS %s (%s)", c.wireMailbox(e.path), stStr)
		}
	}
	if q.retMyRights && e.matchedDirect && e.myRightsFn != nil {
		if rights, ok := e.myRightsFn(); ok {
			c.untagged("MYRIGHTS %s %s", c.wireMailbox(e.path), rights)
		}
	}
}

func formatListCandidateAttrs(e listCandidate, q listQuery) string {
	var parts []string
	if e.noSelect {
		parts = append(parts, `\Noselect`)
	}
	if e.hasChildren {
		parts = append(parts, `\HasChildren`)
	} else {
		parts = append(parts, `\HasNoChildren`)
	}
	if !q.lsub && (q.retSubscribed || q.selSubscribed) && e.subscribed {
		parts = append(parts, `\Subscribed`)
	}
	if e.specialUse != "" {
		parts = append(parts, e.specialUse)
	}
	return strings.Join(parts, " ")
}
