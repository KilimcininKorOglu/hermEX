package imap

import (
	"fmt"
	"maps"
	"sort"
	"strings"
	"time"

	"hermex/internal/notify"
	"hermex/internal/objectstore"
)

const (
	maxNotifyMailboxes          = 256
	supportedNotifyEventsLine   = "MessageNew MessageExpunge FlagChange MailboxName SubscriptionChange MailboxMetadataChange ServerMetadataChange"
	defaultNotifyPollCadenceSec = 30
)

type notifySelectedMode uint8

const (
	notifySelNone notifySelectedMode = iota
	notifySelImmediate
	notifySelDelayed
)

type notifyEventGroup struct {
	filters     []mboxFilter
	isSelected  bool
	msgNew      bool
	msgExpunge  bool
	flagChange  bool
	mailboxName bool
	subChange   bool
	mboxMeta    bool
	serverMeta  bool
	fetchItems  []fetchItem
}

type notifyMboxSnap struct {
	key         string
	storeKey    string
	folderID    int64
	path        string
	uidValidity uint32
	uidNext     uint32
	msgCount    int
	unseen      int
	highModSeq  uint64
	noAccess    bool
	msgNew      bool
	msgExpunge  bool
	flagChange  bool
}

type notifyFolderSnap struct {
	path        string
	subscribed  bool
	hasChildren bool
	specialUse  string
}

type notifyState struct {
	groups            []notifyEventGroup
	selectedMode      notifySelectedMode
	selMsgNew         bool
	selMsgExpunge     bool
	selFlagChange     bool
	selFetchItems     []fetchItem
	watchMailboxName  bool
	watchSubscription bool
	watchMboxMeta     bool
	watchServerMeta   bool

	selKey         string
	selSnap        map[uint32]int64
	selModSeqs     map[uint32]uint64
	otherSnaps     map[string]notifyMboxSnap
	folderSnaps    map[int64]notifyFolderSnap
	mboxMetaSnaps  map[string]map[string]string
	serverMetaSnap map[string]string
}

// cmdNotify handles RFC 5465 NOTIFY SET [STATUS] <event-group>... and NOTIFY NONE.
func (c *conn) cmdNotify(tag string, args []token) {
	if c.state == stateNotAuth {
		c.no(tag, "must authenticate first")
		return
	}
	mode, ok := arg0(args)
	if !ok {
		c.bad(tag, "NOTIFY requires SET or NONE")
		return
	}
	switch strings.ToUpper(mode) {
	case "NONE":
		if len(args) != 1 {
			c.bad(tag, "NOTIFY NONE takes no arguments")
			return
		}
		c.notify = nil
		c.ok(tag, "NOTIFY completed")
	case "SET":
		c.execNotifySet(tag, args[1:])
	default:
		c.bad(tag, "NOTIFY requires SET or NONE")
	}
}

func (c *conn) execNotifySet(tag string, args []token) {
	cur := &tokenCursor{toks: args}
	wantStatus := consumeOptionalStatus(cur)
	groups, errStatus, errMsg := c.parseNotifyEventGroups(cur)
	if errMsg != "" {
		if errStatus == "NO" {
			c.no(tag, errMsg)
		} else {
			c.bad(tag, errMsg)
		}
		return
	}
	ns := buildNotifyState(groups)
	otherCount := c.countNotifyTargets(ns)
	if otherCount > maxNotifyMailboxes {
		c.no(tag, "[NOTIFICATIONOVERFLOW] too many watched mailboxes")
		return
	}
	c.notify = ns
	c.snapshotNotifyAll(wantStatus)
	if c.state == stateSelected && c.sel != nil {
		// RFC 5465 §3.1: NOTIFY SET implies an immediate NOOP on the selected mailbox.
		c.pollNotifySelected(true)
	}
	c.ok(tag, "NOTIFY completed")
}

func consumeOptionalStatus(cur *tokenCursor) bool {
	tok, ok := cur.peek()
	if !ok || !tok.isAtom("STATUS") {
		return false
	}
	cur.next()
	return true
}

func (c *conn) parseNotifyEventGroups(cur *tokenCursor) ([]notifyEventGroup, string, string) {
	var groups []notifyEventGroup
	seenSelected := false
	for !cur.empty() {
		g, status, msg := c.parseOneNotifyGroup(cur)
		if msg != "" {
			return nil, status, msg
		}
		if g.isSelected {
			if seenSelected {
				return nil, "BAD", "only one SELECTED or SELECTED-DELAYED group is allowed"
			}
			seenSelected = true
		}
		groups = append(groups, g)
	}
	if len(groups) == 0 {
		return nil, "BAD", "NOTIFY SET requires at least one event group"
	}
	return groups, "", ""
}

func (c *conn) parseOneNotifyGroup(cur *tokenCursor) (notifyEventGroup, string, string) {
	open, ok := cur.next()
	if !ok || open.kind != tLParen {
		return notifyEventGroup{}, "BAD", "event group must be parenthesized"
	}
	filter, err := c.parseFilterMailbox(cur, false)
	if err != nil {
		return notifyEventGroup{}, "BAD", err.Error()
	}
	isSel := filter.kind == filterSelected || filter.kind == filterSelectedDelayed
	g := notifyEventGroup{filters: []mboxFilter{filter}, isSelected: isSel}
	status, msg := parseNotifyEvents(cur, &g)
	if msg != "" {
		return notifyEventGroup{}, status, msg
	}
	end, ok := cur.next()
	if !ok || end.kind != tRParen {
		return notifyEventGroup{}, "BAD", "unterminated event group"
	}
	if status, msg = validateNotifyGroup(g); msg != "" {
		return notifyEventGroup{}, status, msg
	}
	return g, "", ""
}

func parseNotifyEvents(cur *tokenCursor, g *notifyEventGroup) (string, string) {
	tok, ok := cur.next()
	if !ok {
		return "BAD", "missing event specifier"
	}
	if tok.isAtom("NONE") {
		return "", ""
	}
	if tok.kind != tLParen {
		return "BAD", "event list must be parenthesized or NONE"
	}
	for {
		evTok, ok := cur.next()
		if !ok {
			return "BAD", "unterminated event list"
		}
		if evTok.kind == tRParen {
			return "", ""
		}
		status, msg := applyNotifyEvent(cur, evTok, g)
		if msg != "" {
			return status, msg
		}
	}
}

func applyNotifyEvent(cur *tokenCursor, evTok token, g *notifyEventGroup) (string, string) {
	name, ok := evTok.str()
	if !ok {
		return "BAD", "invalid event name"
	}
	switch strings.ToUpper(name) {
	case "MESSAGENEW":
		return applyMessageNewEvent(cur, g)
	case "MESSAGEEXPUNGE":
		g.msgExpunge = true
	case "FLAGCHANGE":
		g.flagChange = true
	case "MAILBOXNAME":
		g.mailboxName = true
	case "SUBSCRIPTIONCHANGE":
		g.subChange = true
	case "MAILBOXMETADATACHANGE":
		g.mboxMeta = true
	case "SERVERMETADATACHANGE":
		g.serverMeta = true
	default:
		return "NO", fmt.Sprintf("[BADEVENT (%s)] unsupported event", supportedNotifyEventsLine)
	}
	return "", ""
}

func applyMessageNewEvent(cur *tokenCursor, g *notifyEventGroup) (string, string) {
	g.msgNew = true
	next, ok := cur.peek()
	if !ok || next.kind != tLParen {
		return "", ""
	}
	if !g.isSelected {
		return "BAD", "MessageNew fetch attributes require SELECTED or SELECTED-DELAYED"
	}
	slice, consumed, err := extractParenSlice(cur)
	if err != nil {
		return "BAD", err.Error()
	}
	items, err := parseFetchItems(slice)
	if err != nil {
		return "BAD", "invalid MessageNew fetch attributes"
	}
	g.fetchItems = items
	cur.i += consumed
	return "", ""
}

func extractParenSlice(cur *tokenCursor) ([]token, int, error) {
	depth := 0
	for off := 0; cur.i+off < len(cur.toks); off++ {
		switch cur.toks[cur.i+off].kind {
		case tLParen:
			depth++
		case tRParen:
			depth--
			if depth == 0 {
				return cur.toks[cur.i : cur.i+off+1], off + 1, nil
			}
		}
	}
	return nil, 0, fmt.Errorf("%w: unterminated MessageNew fetch attribute list", errProtocol)
}

func validateNotifyGroup(g notifyEventGroup) (string, string) {
	if g.isSelected && (g.mailboxName || g.subChange || g.mboxMeta || g.serverMeta) {
		return "BAD", "only message events are valid with SELECTED"
	}
	if g.flagChange && (!g.msgNew || !g.msgExpunge) {
		return "BAD", "FlagChange requires MessageNew and MessageExpunge"
	}
	if g.msgNew != g.msgExpunge {
		return "BAD", "MessageNew and MessageExpunge must be specified together"
	}
	return "", ""
}

func buildNotifyState(groups []notifyEventGroup) *notifyState {
	ns := &notifyState{
		groups:        groups,
		selSnap:       make(map[uint32]int64),
		selModSeqs:    make(map[uint32]uint64),
		otherSnaps:    make(map[string]notifyMboxSnap),
		folderSnaps:   make(map[int64]notifyFolderSnap),
		mboxMetaSnaps: make(map[string]map[string]string),
	}
	for i := range groups {
		mergeGroupIntoState(ns, groups[i])
	}
	return ns
}

func mergeGroupIntoState(ns *notifyState, g notifyEventGroup) {
	if g.isSelected {
		ns.selectedMode = notifySelImmediate
		if g.filters[0].kind == filterSelectedDelayed {
			ns.selectedMode = notifySelDelayed
		}
		ns.selMsgNew = g.msgNew
		ns.selMsgExpunge = g.msgExpunge
		ns.selFlagChange = g.flagChange
		ns.selFetchItems = g.fetchItems
		return
	}
	ns.watchMailboxName = ns.watchMailboxName || g.mailboxName
	ns.watchSubscription = ns.watchSubscription || g.subChange
	ns.watchMboxMeta = ns.watchMboxMeta || g.mboxMeta
	ns.watchServerMeta = ns.watchServerMeta || g.serverMeta
}

func (c *conn) countNotifyTargets(ns *notifyState) int {
	seen := make(map[string]bool)
	for i := range ns.groups {
		g := ns.groups[i]
		if g.isSelected || (!g.msgNew && !g.msgExpunge && !g.flagChange && !g.mboxMeta) {
			continue
		}
		for _, t := range c.resolveFilterMailboxes(g.filters, false) {
			seen[notifyTargetKey(t)] = true
		}
	}
	return len(seen)
}

func notifyTargetKey(t multiSearchTarget) string {
	return fmt.Sprintf("%s:%d", t.storeKey, t.folderID)
}

func (c *conn) selectedNotifyKey() string {
	if c.state != stateSelected || c.sel == nil {
		return ""
	}
	if c.selRemotePub {
		return fmt.Sprintf("rpub:%d:%s:%d", c.remotePubNode, c.remotePubDom, c.sel.id)
	}
	return fmt.Sprintf("%s:%d", c.curStore().Dir(), c.sel.id)
}

func (c *conn) snapshotNotifyAll(emitStatus bool) {
	if c.notify == nil {
		return
	}
	c.syncNotifySelected()
	c.notify.otherSnaps = c.captureOtherSnaps(c.notify, emitStatus)
	c.notify.folderSnaps = c.captureFolderSnaps()
	c.notify.mboxMetaSnaps = c.captureMboxMetaSnaps(c.notify)
	if c.notify.watchServerMeta {
		c.notify.serverMetaSnap = c.captureServerMetaSnap()
	}
}

func (c *conn) syncNotifySelected() {
	if c.notify == nil {
		return
	}
	if c.state != stateSelected || c.sel == nil {
		c.notify.selKey = ""
		c.notify.selSnap = make(map[uint32]int64)
		c.notify.selModSeqs = make(map[uint32]uint64)
		return
	}
	c.notify.selKey = c.selectedNotifyKey()
	c.notify.selSnap = make(map[uint32]int64, len(c.sel.msgs))
	for i := range c.sel.msgs {
		c.notify.selSnap[c.sel.msgs[i].UID] = c.sel.msgs[i].Flags
	}
	if ms, err := c.modseqMap(); err == nil {
		c.notify.selModSeqs = ms
	}
}

func (c *conn) syncNotifyAfterSelfMutation() {
	if c.notify == nil {
		return
	}
	c.syncNotifySelected()
	c.notify.otherSnaps = c.captureOtherSnaps(c.notify, false)
	c.notify.folderSnaps = c.captureFolderSnaps()
	c.notify.mboxMetaSnaps = c.captureMboxMetaSnaps(c.notify)
	if c.notify.watchServerMeta {
		c.notify.serverMetaSnap = c.captureServerMetaSnap()
	}
}

func (c *conn) captureOtherSnaps(ns *notifyState, emitInitial bool) map[string]notifyMboxSnap {
	snaps := make(map[string]notifyMboxSnap)
	selKey := c.selectedNotifyKey()
	for i := range ns.groups {
		c.mergeNotifyGroupSnaps(snaps, ns.groups[i], selKey)
	}
	if emitInitial {
		c.emitInitialNotifyStatus(snaps)
	}
	return snaps
}

func (c *conn) mergeNotifyGroupSnaps(snaps map[string]notifyMboxSnap, g notifyEventGroup, selKey string) {
	if g.isSelected || (!g.msgNew && !g.msgExpunge && !g.flagChange) {
		return
	}
	for _, t := range c.resolveFilterMailboxes(g.filters, false) {
		key := notifyTargetKey(t)
		if key == selKey {
			continue
		}
		if snap, ok := c.readNotifyMboxSnap(t, g); ok {
			snaps[key] = mergeNotifySnap(snaps[key], snap)
		}
	}
}

func mergeNotifySnap(prev, next notifyMboxSnap) notifyMboxSnap {
	if prev.key == "" {
		return next
	}
	next.msgNew = next.msgNew || prev.msgNew
	next.msgExpunge = next.msgExpunge || prev.msgExpunge
	next.flagChange = next.flagChange || prev.flagChange
	return next
}

func (c *conn) readNotifyMboxSnap(t multiSearchTarget, g notifyEventGroup) (notifyMboxSnap, bool) {
	key := notifyTargetKey(t)
	if !t.readable {
		return notifyMboxSnap{
			key: key, storeKey: t.storeKey, folderID: t.folderID, path: t.path,
			noAccess: true, msgNew: g.msgNew, msgExpunge: g.msgExpunge, flagChange: g.flagChange,
		}, true
	}
	stgt, ok := c.loadSearchTarget(t)
	if !ok {
		return notifyMboxSnap{}, false
	}
	unseen := countUnseenMessages(stgt.msgs)
	uidNext := uint32(0)
	highMod := uint64(0)
	if !t.remotePub && t.st != nil {
		if meta, err := c.readStatusMeta(t.st, t.folderID); err == nil {
			uidNext = meta.uidNext
			highMod = meta.highModSeq
		}
	}
	return notifyMboxSnap{
		key: key, storeKey: t.storeKey, folderID: t.folderID, path: t.path,
		uidValidity: stgt.uidValidity, uidNext: uidNext, msgCount: len(stgt.msgs),
		unseen: unseen, highModSeq: highMod,
		msgNew: g.msgNew, msgExpunge: g.msgExpunge, flagChange: g.flagChange,
	}, true
}

func countUnseenMessages(msgs []objectstore.MessageInfo) int {
	unseen, deleted, size := statusCounts(msgs)
	if deleted < 0 || size < 0 {
		return unseen
	}
	return unseen
}

func (c *conn) emitInitialNotifyStatus(snaps map[string]notifyMboxSnap) {
	keys := sortedMapKeys(snaps)
	for _, k := range keys {
		s := snaps[k]
		if s.noAccess {
			c.untagged(`LIST (\NoAccess) "%s" %s`, hierarchySep, c.wireMailbox(s.path))
			continue
		}
		parts := initialStatusParts(s)
		if len(parts) > 0 {
			c.untagged("STATUS %s (%s)", c.wireMailbox(s.path), strings.Join(parts, " "))
		}
	}
}

func initialStatusParts(s notifyMboxSnap) []string {
	var parts []string
	if s.msgNew {
		parts = append(parts, fmt.Sprintf("UIDVALIDITY %d", s.uidValidity), fmt.Sprintf("UIDNEXT %d", s.uidNext), fmt.Sprintf("MESSAGES %d", s.msgCount))
	} else if s.msgExpunge {
		parts = append(parts, fmt.Sprintf("MESSAGES %d", s.msgCount))
	}
	if s.flagChange {
		if !s.msgNew {
			parts = append(parts, fmt.Sprintf("UIDVALIDITY %d", s.uidValidity))
		}
		parts = append(parts, fmt.Sprintf("HIGHESTMODSEQ %d", s.highModSeq))
	}
	return parts
}

func (c *conn) captureFolderSnaps() map[int64]notifyFolderSnap {
	out := make(map[int64]notifyFolderSnap)
	if c.st == nil {
		return out
	}
	tree, err := loadFolderTree(c.st)
	if err != nil {
		return out
	}
	for _, n := range tree.nodes {
		out[n.info.ID] = notifyFolderSnap{
			path:        n.path,
			subscribed:  n.info.Subscribed,
			hasChildren: n.hasChildren,
			specialUse:  specialUse(n.info.ID),
		}
	}
	return out
}

func (c *conn) captureMboxMetaSnaps(ns *notifyState) map[string]map[string]string {
	out := make(map[string]map[string]string)
	if !ns.watchMboxMeta {
		return out
	}
	for i := range ns.groups {
		g := ns.groups[i]
		if !g.mboxMeta {
			continue
		}
		for _, t := range c.resolveFilterMailboxes(g.filters, true) {
			if t.remotePub || t.st == nil {
				continue
			}
			rows, err := t.st.ListIMAPMetadata(t.folderID, "")
			if err != nil {
				continue
			}
			m := make(map[string]string, len(rows))
			for _, r := range rows {
				m[r.Name] = r.Value
			}
			out[t.path] = m
		}
	}
	return out
}

func (c *conn) captureServerMetaSnap() map[string]string {
	ms := c.srv.metadataDirectory()
	if ms == nil {
		return nil
	}
	rows, err := ms.ListIMAPServerMetadata("")
	if err != nil {
		return nil
	}
	out := make(map[string]string, len(rows))
	for _, r := range rows {
		out[r.Name] = r.Value
	}
	return out
}

// pollNotify checks every active RFC 5465 watch target and emits untagged
// responses for external changes since the previous snapshot.
func (c *conn) pollNotify(allowExpunge bool) {
	if c.notify == nil {
		return
	}
	c.pollNotifySelected(allowExpunge)
	c.pollNotifyOtherMailboxes()
	c.pollNotifyFolders()
	c.pollNotifyMetadata()
}

func (c *conn) pollNotifySelected(allowExpunge bool) {
	ns := c.notify
	if ns == nil || ns.selectedMode == notifySelNone || c.state != stateSelected || c.sel == nil {
		return
	}
	fresh, err := c.reloadSelected()
	if err != nil {
		return
	}
	vanished := vanishedUIDs(c.sel.msgs, fresh.msgs)
	// RFC 5465 §6.1.2: delay expunge and keep MSN view stable under SELECTED-DELAYED.
	if len(vanished) > 0 && ns.selectedMode == notifySelDelayed && !allowExpunge {
		return
	}
	c.emitSelectedNotifyDiff(fresh, vanished)
}

func vanishedUIDs(oldMsgs, newMsgs []objectstore.MessageInfo) []uint32 {
	live := make(map[uint32]bool, len(newMsgs))
	for i := range newMsgs {
		live[newMsgs[i].UID] = true
	}
	var out []uint32
	for i := range oldMsgs {
		if !live[oldMsgs[i].UID] {
			out = append(out, oldMsgs[i].UID)
		}
	}
	return out
}

func (c *conn) emitSelectedNotifyDiff(fresh *selectedMailbox, vanished []uint32) {
	ns := c.notify
	oldSnap := maps.Clone(ns.selSnap)
	newCount := countAddedUIDs(oldSnap, fresh.msgs)
	if ns.selMsgExpunge && len(vanished) > 0 {
		c.emitNotifyExpunges(vanished)
	}
	c.sel = fresh
	c.syncNotifySelected()
	if ns.selMsgNew && newCount > 0 {
		c.emitNotifyNewMessages(oldSnap)
	}
	if ns.selFlagChange {
		c.emitNotifyFlagChanges(oldSnap)
	}
}

func countAddedUIDs(oldSnap map[uint32]int64, msgs []objectstore.MessageInfo) int {
	added := 0
	for i := range msgs {
		if _, exists := oldSnap[msgs[i].UID]; !exists {
			added++
		}
	}
	return added
}

func (c *conn) emitNotifyExpunges(vanished []uint32) {
	if c.useVanished() {
		c.untagged("VANISHED %s", esearchSet(vanished))
		return
	}
	live := make(map[uint32]bool, len(vanished))
	for _, u := range vanished {
		live[u] = true
	}
	view := make([]objectstore.MessageInfo, len(c.sel.msgs))
	copy(view, c.sel.msgs)
	for i := 0; i < len(view); {
		if !live[view[i].UID] {
			i++
			continue
		}
		c.untagged("%d EXPUNGE", i+1)
		view = append(view[:i], view[i+1:]...)
	}
}

func (c *conn) emitNotifyNewMessages(oldSnap map[uint32]int64) {
	c.untagged("%d EXISTS", c.sel.maxSeq())
	if !c.imap4rev2 {
		c.untagged("0 RECENT")
	}
	if len(c.notify.selFetchItems) == 0 {
		return
	}
	threadIDs := c.loadFetchThreadIDs(c.notify.selFetchItems)
	modseqs, err := c.loadFetchModSeqs(c.notify.selFetchItems, 0)
	if err != nil {
		modseqs = nil
	}
	for i := range c.sel.msgs {
		if _, exists := oldSnap[c.sel.msgs[i].UID]; exists {
			continue
		}
		// #nosec G115 -- sequence number bounded by slice length
		c.writeNotifyFetch(uint32(i+1), i, c.notify.selFetchItems, modseqs, threadIDs)
	}
}

func (c *conn) writeNotifyFetch(seq uint32, idx int, items []fetchItem, modseqs map[uint32]uint64, threadIDs map[int64]string) {
	r := &fetchRenderer{c: c, msg: c.sel.msgs[idx], threadIDs: threadIDs}
	var fields []string
	for _, it := range items {
		if field, ok := r.fieldNoSideEffects(it, modseqs); ok {
			fields = append(fields, field)
		}
	}
	c.emitFetchLine(seq, c.sel.msgs[idx].UID, fields)
	c.flush()
}

func (r *fetchRenderer) fieldNoSideEffects(it fetchItem, modseqs map[uint32]uint64) (string, bool) {
	field, ok, reads := r.field(it, modseqs)
	if !ok {
		return "", false
	}
	if reads {
		return field, true
	}
	return field, true
}

func (c *conn) emitNotifyFlagChanges(oldSnap map[uint32]int64) {
	for i := range c.sel.msgs {
		m := c.sel.msgs[i]
		prevFlags, exists := oldSnap[m.UID]
		if !exists || prevFlags == m.Flags {
			continue
		}
		parts := []string{
			fmt.Sprintf("UID %d", m.UID),
			fmt.Sprintf("FLAGS (%s)", formatFlags(m.Flags, false)),
		}
		if c.condstore {
			parts = append(parts, fmt.Sprintf("MODSEQ (%d)", c.notify.selModSeqs[m.UID]))
		}
		if c.uidOnly {
			c.untagged("%d UIDFETCH (%s)", m.UID, strings.Join(parts, " "))
			continue
		}
		// #nosec G115 -- sequence number bounded by slice length
		c.untagged("%d FETCH (%s)", uint32(i+1), strings.Join(parts, " "))
	}
}

func (c *conn) pollNotifyOtherMailboxes() {
	ns := c.notify
	cur := c.captureOtherSnaps(ns, false)
	for key, next := range cur {
		prev, existed := ns.otherSnaps[key]
		if !existed {
			if next.noAccess {
				c.untagged(`LIST (\NoAccess) "%s" %s`, hierarchySep, c.wireMailbox(next.path))
			}
			continue
		}
		c.emitOtherSnapDiff(prev, next)
	}
	ns.otherSnaps = cur
}

func (c *conn) emitOtherSnapDiff(prev, next notifyMboxSnap) {
	if prev.noAccess != next.noAccess {
		if next.noAccess {
			c.untagged(`LIST (\NoAccess) "%s" %s`, hierarchySep, c.wireMailbox(next.path))
			return
		}
		c.untagged(`LIST (\HasNoChildren) "%s" %s`, hierarchySep, c.wireMailbox(next.path))
	}
	if next.noAccess {
		return
	}
	parts := otherDiffStatusParts(prev, next, c.condstore || c.qresync)
	if len(parts) > 0 {
		c.untagged("STATUS %s (%s)", c.wireMailbox(next.path), strings.Join(parts, " "))
	}
}

func otherDiffStatusParts(prev, next notifyMboxSnap, includeModSeq bool) []string {
	if msgCountOrUIDNextChanged(prev, next) {
		parts := []string{fmt.Sprintf("UIDNEXT %d", next.uidNext), fmt.Sprintf("MESSAGES %d", next.msgCount)}
		if includeModSeq {
			parts = append(parts, fmt.Sprintf("HIGHESTMODSEQ %d", next.highModSeq))
		}
		return parts
	}
	if !next.flagChange {
		return nil
	}
	return flagDiffStatusParts(prev, next, includeModSeq)
}

func msgCountOrUIDNextChanged(prev, next notifyMboxSnap) bool {
	return (next.msgNew || next.msgExpunge) && (next.msgCount != prev.msgCount || next.uidNext != prev.uidNext)
}

func flagDiffStatusParts(prev, next notifyMboxSnap, includeModSeq bool) []string {
	modChanged := includeModSeq && next.highModSeq > prev.highModSeq
	if next.uidValidity == prev.uidValidity && !modChanged && next.unseen == prev.unseen {
		return nil
	}
	parts := []string{fmt.Sprintf("UIDVALIDITY %d", next.uidValidity)}
	if includeModSeq {
		parts = append(parts, fmt.Sprintf("HIGHESTMODSEQ %d", next.highModSeq))
	}
	if next.unseen != prev.unseen {
		parts = append(parts, fmt.Sprintf("UNSEEN %d", next.unseen))
	}
	return parts
}

func (c *conn) pollNotifyFolders() {
	ns := c.notify
	if !ns.watchMailboxName && !ns.watchSubscription {
		return
	}
	cur := c.captureFolderSnaps()
	renamedOld := c.emitFolderUpdates(ns, cur)
	if ns.watchMailboxName {
		for fid, oldSnap := range ns.folderSnaps {
			if _, stillExists := cur[fid]; !stillExists && !hasRenamedAncestor(oldSnap.path, renamedOld) {
				c.untagged(`LIST (\NonExistent) "%s" %s`, hierarchySep, c.wireMailbox(oldSnap.path))
			}
		}
	}
	ns.folderSnaps = cur
}

func (c *conn) emitFolderUpdates(ns *notifyState, cur map[int64]notifyFolderSnap) map[string]bool {
	renamedOld := make(map[string]bool)
	var renames []folderRenamePair
	for fid, next := range cur {
		prev, existed := ns.folderSnaps[fid]
		if !existed {
			if ns.watchMailboxName {
				c.untagged(`LIST (%s) "%s" %s`, formatNotifyFolderAttrs(next), hierarchySep, c.wireMailbox(next.path))
			}
			continue
		}
		if prev.path != next.path {
			renamedOld[prev.path] = true
			renames = append(renames, folderRenamePair{prevPath: prev.path, next: next})
			continue
		}
		if ns.watchSubscription && prev.subscribed != next.subscribed {
			c.untagged(`LIST (%s) "%s" %s`, formatNotifyFolderAttrs(next), hierarchySep, c.wireMailbox(next.path))
		}
	}
	c.emitRenamedFolders(ns, renames, renamedOld)
	return renamedOld
}

type folderRenamePair struct {
	prevPath string
	next     notifyFolderSnap
}

func (c *conn) emitRenamedFolders(ns *notifyState, renames []folderRenamePair, renamedOld map[string]bool) {
	if !ns.watchMailboxName {
		return
	}
	sort.Slice(renames, func(i, j int) bool { return renames[i].prevPath < renames[j].prevPath })
	for _, r := range renames {
		if hasRenamedAncestor(r.prevPath, renamedOld) {
			continue
		}
		c.untagged(`LIST (%s) "%s" %s ("OLDNAME" (%s))`, formatNotifyFolderAttrs(r.next), hierarchySep, c.wireMailbox(r.next.path), c.wireMailbox(r.prevPath))
	}
}

func hasRenamedAncestor(path string, renamed map[string]bool) bool {
	for old := range renamed {
		if strings.HasPrefix(path, old+hierarchySep) {
			return true
		}
	}
	return false
}

func formatNotifyFolderAttrs(f notifyFolderSnap) string {
	var parts []string
	if f.hasChildren {
		parts = append(parts, `\HasChildren`)
	} else {
		parts = append(parts, `\HasNoChildren`)
	}
	if f.subscribed {
		parts = append(parts, `\Subscribed`)
	}
	if f.specialUse != "" {
		parts = append(parts, f.specialUse)
	}
	return strings.Join(parts, " ")
}

func (c *conn) pollNotifyMetadata() {
	ns := c.notify
	if ns.watchMboxMeta {
		cur := c.captureMboxMetaSnaps(ns)
		c.emitMboxMetaDiff(ns.mboxMetaSnaps, cur)
		ns.mboxMetaSnaps = cur
	}
	if ns.watchServerMeta {
		cur := c.captureServerMetaSnap()
		changed := diffMetaMap(ns.serverMetaSnap, cur)
		if len(changed) > 0 {
			c.untagged(`METADATA "" %s`, joinQuotedEntries(changed))
		}
		ns.serverMetaSnap = cur
	}
}

func (c *conn) emitMboxMetaDiff(prevAll, curAll map[string]map[string]string) {
	seen := make(map[string]bool)
	for path, cur := range curAll {
		seen[path] = true
		if changed := diffMetaMap(prevAll[path], cur); len(changed) > 0 {
			c.untagged("METADATA %s %s", c.wireMailbox(path), joinQuotedEntries(changed))
		}
	}
	for path, prev := range prevAll {
		if seen[path] {
			continue
		}
		if changed := diffMetaMap(prev, nil); len(changed) > 0 {
			c.untagged("METADATA %s %s", c.wireMailbox(path), joinQuotedEntries(changed))
		}
	}
}

func diffMetaMap(prev, cur map[string]string) []string {
	var changed []string
	for k, v := range cur {
		if pv, ok := prev[k]; !ok || pv != v {
			changed = append(changed, k)
		}
	}
	for k := range prev {
		if _, ok := cur[k]; !ok {
			changed = append(changed, k)
		}
	}
	sort.Strings(changed)
	return changed
}

func joinQuotedEntries(names []string) string {
	quoted := make([]string, len(names))
	for i, n := range names {
		quoted[i] = safeQuoted(n)
	}
	return strings.Join(quoted, " ")
}

func sortedMapKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func (c *conn) notifyWatchDirs() []string {
	var dirs []string
	if c.st != nil {
		dirs = append(dirs, c.st.Dir())
	}
	if c.archStore != nil {
		dirs = append(dirs, c.archStore.Dir())
	}
	if c.pubStore != nil {
		dirs = append(dirs, c.pubStore.Dir())
	}
	for _, st := range c.sharedStores {
		if st != nil {
			dirs = append(dirs, st.Dir())
		}
	}
	if c.notify != nil {
		for _, snap := range c.notify.otherSnaps {
			if snap.storeKey != "" && !strings.HasPrefix(snap.storeKey, "rpub:") {
				dirs = append(dirs, snap.storeKey)
			}
		}
	}
	return dirs
}

func (s *Server) effectiveNotifyCadence() time.Duration {
	if s != nil && s.notifyPollCadence > 0 {
		return s.notifyPollCadence
	}
	return defaultNotifyPollCadenceSec * time.Second
}

func (s *Server) registerServerMetaWake() (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	s.serverMetaMu.Lock()
	if s.serverMetaWaiters == nil {
		s.serverMetaWaiters = make(map[chan struct{}]struct{})
	}
	s.serverMetaWaiters[ch] = struct{}{}
	s.serverMetaMu.Unlock()
	return ch, func() {
		s.serverMetaMu.Lock()
		delete(s.serverMetaWaiters, ch)
		s.serverMetaMu.Unlock()
	}
}

func (s *Server) broadcastServerMetaChange() {
	s.serverMetaMu.Lock()
	defer s.serverMetaMu.Unlock()
	for ch := range s.serverMetaWaiters {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// waitForCommandOrNotify blocks between commands while NOTIFY is active,
// pushing unsolicited mailbox updates immediately until client bytes arrive.
func (c *conn) waitForCommandOrNotify() bool {
	wake, cancelWake := notify.RegisterMany(c.srv.waker, c.notifyWatchDirs())
	defer cancelWake()
	metaWake, cancelMeta := c.srv.registerServerMetaWake()
	defer cancelMeta()
	ticker := time.NewTicker(c.srv.effectiveNotifyCadence())
	defer ticker.Stop()

	// Subscribe-then-check closes the gap between a previous command finishing
	// and wake registration so concurrent mutations are never missed.
	c.pollNotify(false)
	c.flush()
	if c.werr != nil {
		return false
	}

	ready := make(chan struct{})
	go func() {
		peeked, peekErr := c.rd.br.Peek(1)
		if len(peeked) == 0 && peekErr != nil {
			close(ready)
			return
		}
		close(ready)
	}()

	for {
		select {
		case <-ready:
			return true
		case <-wake:
			c.pollNotify(false)
			c.flush()
		case <-metaWake:
			c.pollNotify(false)
			c.flush()
		case <-ticker.C:
			c.pollNotify(false)
			c.flush()
		}
		if c.werr != nil {
			return false
		}
	}
}
