package imap

import (
	"strconv"

	"fmt"
	"hermex/internal/directory"
	"strings"
	"time"

	"hermex/internal/logging"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
)

// appendDateLayout is the IMAP date-time used by APPEND and INTERNALDATE.
const appendDateLayout = "02-Jan-2006 15:04:05 -0700"

// cmdStore handles STORE and (byUID) UID STORE: it updates message flags and,
// unless .SILENT, reports the new flags as an untagged FETCH.
func (c *conn) cmdStore(tag string, args []token, byUID bool) {
	if c.state != stateSelected {
		c.no(tag, "no mailbox selected")
		return
	}
	if c.readOnly {
		c.no(tag, "mailbox is read-only")
		return
	}
	if len(args) < 2 {
		c.bad(tag, "STORE requires a sequence set and flags")
		return
	}
	set, ok := c.parseTaggedSeqArg(tag, args[0], byUID)
	if !ok {
		return
	}
	req, problem := c.parseStoreRequest(args[1:])
	if problem != "" {
		c.bad(tag, problem)
		return
	}
	idxs, lastUID, limited := capIndicesDesc(c.sel.msgs, c.countMatchingSelected(set, byUID), c.messageLimitCap())
	modified, reported, storeChanges, denied, err := c.applyStoreIndices(tag, idxs, req)
	if err != nil {
		c.no(tag, "cannot read message modseqs")
		return
	}
	if len(storeChanges) > 0 && !denied {
		c.triggerIMAPSieveFlags(storeChanges)
	}
	if err := c.emitStoreFetches(reported, byUID); err != nil {
		c.no(tag, "cannot read message modseqs")
		return
	}
	c.syncNotifyAfterSelfMutation()
	c.finishStoreReply(tag, byUID, denied, modified, lastUID, limited)
}

func (c *conn) finishStoreReply(tag string, byUID, denied bool, modified []uint32, lastUID uint32, limited bool) {
	if denied {
		c.no(tag, "[NOPERM] permission denied")
		return
	}
	verb := copyMoveVerb("STORE", byUID)
	if len(modified) > 0 {
		c.ok(tag, fmt.Sprintf("[MODIFIED %s] %s completed", uidList(modified), verb))
		return
	}
	if limited {
		lim := c.messageLimitCap()
		c.ok(tag, messageLimitReply(lim, lastUID, verb, fmt.Sprintf("completed for the last %d messages", lim)))
		return
	}
	c.ok(tag, verb+" completed")
}

// emitStoreFetches emits untagged FETCH replies for STORE, reading fresh
// modseqs when CONDSTORE is active.
func (c *conn) emitStoreFetches(reported []int, byUID bool) error {
	var postModseqs map[uint32]uint64
	if c.condstore {
		var err error
		postModseqs, err = c.modseqMap()
		if err != nil {
			return err
		}
	}
	for _, i := range reported {
		c.emitOneStoreFetch(i, byUID, postModseqs)
	}
	return nil
}

func (c *conn) emitOneStoreFetch(i int, byUID bool, postModseqs map[uint32]uint64) {
	msg := c.sel.msgs[i]
	fields := storeFetchFields(msg, byUID, c.condstore, postModseqs)
	if c.uidOnly {
		c.untagged("%d UIDFETCH (%s)", msg.UID, fields)
		return
	}
	// #nosec G115 -- an IMAP sequence number, an index into the selected mailbox's in-memory message list
	c.untagged("%d FETCH (%s)", uint32(i+1), fields)
}

// parseStoreRequest reads the part of a STORE after its sequence set: an optional
// (UNCHANGEDSINCE n) modifier (RFC 7162), the item, and the flag list. A non-empty
// problem is the protocol error to report.
func (c *conn) parseStoreRequest(args []token) (storeRequest, string) {
	rest, unchangedSince, condUsed, ok := parseUnchangedSince(args)
	if !ok {
		return storeRequest{}, "invalid STORE modifier"
	}
	if condUsed {
		c.condstore = true
	}
	if len(rest) < 2 {
		return storeRequest{}, "STORE requires an item and flags"
	}
	itemText, ok := rest[0].str()
	if !ok {
		return storeRequest{}, "invalid STORE item"
	}
	mode, silent, ok := parseStoreItem(itemText)
	if !ok {
		return storeRequest{}, "invalid STORE item"
	}
	return storeRequest{
		mode:           mode,
		silent:         silent,
		names:          flagValue(rest[1:]),
		condUsed:       condUsed,
		unchangedSince: unchangedSince,
	}, ""
}

// storeRequest is one parsed STORE: which flags to apply, how, whether the client
// suppressed the FETCH replies, and the CONDSTORE guard it set.
type storeRequest struct {
	mode           byte
	silent         bool
	names          []string
	condUsed       bool
	unchangedSince uint64
}

// applyStore writes the requested flag change to every message in the set. It
// returns the UIDs UNCHANGEDSINCE rejected (their modseq had moved on) and the
// message indices to report back via FETCH.
type flagChangeItem struct {
	uid         uint32
	changedMask int64
}

func (c *conn) applyStoreIndices(tag string, idxs []int, req storeRequest) (modified []uint32, reported []int, changes []flagChangeItem, denied bool, err error) {
	preModseqs, err := c.loadPreModseqs(req.condUsed)
	if err != nil {
		return nil, nil, nil, false, err
	}
	pr := newProgressReporter(c, tag, len(idxs))
	for pos, i := range idxs {
		pr.tick(pos)
		if isModSeqStale(req, preModseqs, c.sel.msgs[i].UID) {
			modified = append(modified, c.sel.msgs[i].UID)
			continue
		}
		ch, ok, wasDenied := c.applyStoreOne(i, req)
		denied = denied || wasDenied
		if wasDenied {
			continue
		}
		if ok {
			changes = append(changes, ch)
		}
		if !req.silent || req.condUsed {
			reported = append(reported, i)
		}
	}
	return modified, reported, changes, denied, nil
}

func isModSeqStale(req storeRequest, preModseqs map[uint32]uint64, uid uint32) bool {
	return req.condUsed && preModseqs[uid] > req.unchangedSince
}

func (c *conn) applyStoreOne(i int, req storeRequest) (flagChangeItem, bool, bool) {
	if !c.canEditSelected(c.sel.msgs[i]) {
		return flagChangeItem{}, false, true
	}
	if diff := c.storeFlags(i, req); diff != 0 {
		return flagChangeItem{uid: c.sel.msgs[i].UID, changedMask: diff}, true, false
	}
	return flagChangeItem{}, false, false
}

func (c *conn) loadPreModseqs(condUsed bool) (map[uint32]uint64, error) {
	if !condUsed {
		return nil, nil
	}
	return c.modseqMap()
}

func (c *conn) storeMsgKey(i int, byUID bool) uint32 {
	if byUID {
		return c.sel.msgs[i].UID
	}
	// #nosec G115 -- an IMAP sequence number, an index into the selected mailbox's in-memory message list
	return uint32(i + 1)
}

// storeFlags applies the flag change to one message, updating the session copy
// only once the store took the write.
func (c *conn) storeFlags(i int, req storeRequest) int64 {
	oldFlags := c.sel.msgs[i].Flags
	newFlags := applyFlagNames(oldFlags, req.mode, req.names)
	if newFlags == oldFlags {
		return 0
	}
	if err := c.selSetMessageFlags(c.sel.msgs[i].UID, newFlags); err != nil {
		return 0
	}
	c.sel.msgs[i].Flags = newFlags
	return oldFlags ^ newFlags
}

// storeFetchFields builds the FETCH data for a STORE reply: FLAGS, the UID for a
// UID STORE, and MODSEQ once CONDSTORE is enabled.
func storeFetchFields(m objectstore.MessageInfo, byUID, condstore bool, modseqs map[uint32]uint64) string {
	parts := []string{fmt.Sprintf("FLAGS (%s)", formatFlags(m.Flags, false))}
	if byUID {
		parts = append(parts, fmt.Sprintf("UID %d", m.UID))
	}
	if condstore {
		parts = append(parts, fmt.Sprintf("MODSEQ (%d)", modseqs[m.UID]))
	}
	return strings.Join(parts, " ")
}

// parseStoreItem decodes a STORE item like "+FLAGS.SILENT" into a fold mode
// ('+', '-', or ' ' for replace) and whether the .SILENT suffix was present.
func parseStoreItem(item string) (mode byte, silent bool, ok bool) {
	item = strings.ToUpper(item)
	mode = ' '
	if strings.HasPrefix(item, "+") {
		mode, item = '+', item[1:]
	} else if strings.HasPrefix(item, "-") {
		mode, item = '-', item[1:]
	}
	if s, found := strings.CutSuffix(item, ".SILENT"); found {
		silent, item = true, s
	}
	return mode, silent, item == "FLAGS"
}

// flagValue extracts the flag names from a STORE value: a parenthesized list or
// a bare sequence of flag atoms.
func flagValue(args []token) []string {
	if len(args) > 0 && args[0].kind == tLParen {
		return parenAtoms(args)
	}
	var names []string
	for _, t := range args {
		if s, ok := t.str(); ok {
			names = append(names, s)
		}
	}
	return names
}

// cmdExpunge handles EXPUNGE: it permanently removes \Deleted messages and
// reports each removal as an untagged EXPUNGE.
func (c *conn) cmdExpunge(tag string) {
	if c.state != stateSelected {
		c.no(tag, "no mailbox selected")
		return
	}
	if c.readOnly {
		c.no(tag, "mailbox is read-only")
		return
	}
	c.answerExpunge(tag, "EXPUNGE", c.doExpunge(tag, true))
}

// isDeleted reports whether a message carries \Deleted, the mark EXPUNGE acts on.
func isDeleted(m objectstore.MessageInfo) bool { return m.Flags&objectstore.FlagDeleted != 0 }

// answerExpunge ends an expunging command: OK when every \Deleted message went,
// NO when the store kept any (those keep their slot and get no EXPUNGE).
func (c *conn) answerExpunge(tag, cmd string, failed int) {
	if failed > 0 {
		c.no(tag, fmt.Sprintf("%s: %d message(s) could not be expunged", cmd, failed))
		return
	}
	c.ok(tag, cmd+" completed")
}

func (c *conn) useVanished() bool {
	return c.qresync || c.uidOnly
}

// doExpunge soft-deletes every \Deleted message into the Recoverable Items
// dumpster and rebuilds the snapshot, reporting how many the store refused. When
// emit is true it announces each removal (see expungeWhere).
func (c *conn) doExpunge(tag string, emit bool) int {
	vanished, failed := c.expungeWhere(tag, isDeleted, emit)
	if len(vanished) > 0 {
		c.auditMailboxAction(directory.MailboxAuditActionDelete, map[string]any{
			"folder": c.sel.path,
			"count":  len(vanished),
		})
	}
	// QRESYNC/UIDONLY: one VANISHED line replaces per-message EXPUNGE replies.
	if emit && c.useVanished() && len(vanished) > 0 {
		c.untagged("VANISHED %s", esearchSet(vanished))
	}
	c.flush()
	c.syncNotifyAfterSelfMutation()
	return failed
}

// cmdUIDExpunge handles UID EXPUNGE (RFC 4315): it expunges only the \Deleted
// messages whose UID is in the set, leaving other \Deleted messages in place.
func (c *conn) cmdUIDExpunge(tag string, args []token) {
	if c.state != stateSelected {
		c.no(tag, "no mailbox selected")
		return
	}
	if c.readOnly {
		c.no(tag, "mailbox is read-only")
		return
	}
	if len(args) < 1 {
		c.bad(tag, "UID EXPUNGE requires a sequence set")
		return
	}
	set, ok := c.parseTaggedSeqArg(tag, args[0], true)
	if !ok {
		return
	}
	idxs, lastUID, limited := capIndicesDesc(c.sel.msgs, c.countDeletedMatchingSelected(set), c.messageLimitCap())
	allowed := make(map[uint32]bool, len(idxs))
	for _, i := range idxs {
		allowed[c.sel.msgs[i].UID] = true
	}
	vanished, failed := c.expungeWhere(tag, func(m objectstore.MessageInfo) bool {
		return isDeleted(m) && allowed[m.UID]
	}, true)
	if c.useVanished() && len(vanished) > 0 {
		c.untagged("VANISHED %s", esearchSet(vanished))
	}
	c.flush()
	c.syncNotifyAfterSelfMutation()
	c.answerExpungeWithLimit(tag, "UID EXPUNGE", failed, lastUID, limited)
}

func (c *conn) answerExpungeWithLimit(tag, cmd string, failed int, lastUID uint32, limited bool) {
	if failed > 0 {
		c.no(tag, fmt.Sprintf("%s: %d message(s) could not be expunged", cmd, failed))
		return
	}
	if limited {
		lim := c.messageLimitCap()
		c.ok(tag, messageLimitReply(lim, lastUID, cmd, fmt.Sprintf("completed for the last %d messages", lim)))
		return
	}
	c.ok(tag, cmd+" completed")
}

// expungeWhere soft-deletes every message match selects and returns the UIDs that went plus how many the store refused. When
// emit is set, each removal gets an EXPUNGE numbered against the shrinking mailbox
// (RFC 3501 7.4.1); QRESYNC/UIDONLY clients get one VANISHED from the caller instead.
func (c *conn) expungeWhere(tag string, match func(objectstore.MessageInfo) bool, emit bool) (vanished []uint32, failed int) {
	var survivors []objectstore.MessageInfo
	seq := uint32(1)
	pr := newProgressReporter(c, tag, len(c.sel.msgs))
	for i, m := range c.sel.msgs {
		pr.tick(i)
		if !match(m) {
			survivors = append(survivors, m)
			seq++
			continue
		}
		if !c.deleteOneForExpunge(m) {
			failed++
			survivors = append(survivors, m)
			seq++
			continue
		}
		vanished = append(vanished, m.UID)
		if emit && !c.useVanished() {
			c.untagged("%d EXPUNGE", seq) // removed; the next message takes this slot
		}
	}
	c.sel.msgs = survivors
	return vanished, failed
}

func (c *conn) deleteOneForExpunge(m objectstore.MessageInfo) bool {
	if !c.canDeleteSelected(m) {
		return false
	}
	if err := c.selSoftDelete(m.UID); err != nil {
		c.event(logging.LevelError, "expunge.fail", logging.Fields{"folder": c.sel.id, "uid": m.UID, "error": err.Error()})
		return false
	}
	return true
}

// uidList renders a comma-separated UID set for an APPENDUID/COPYUID response code.
func uidList(ns []uint32) string {
	parts := make([]string, len(ns))
	for i, n := range ns {
		parts[i] = fmt.Sprintf("%d", n)
	}
	return strings.Join(parts, ",")
}

// cmdClose handles CLOSE: it silently expunges \Deleted messages and returns to
// the authenticated (no mailbox selected) state.
func (c *conn) cmdClose(tag string) {
	if c.state != stateSelected {
		c.no(tag, "no mailbox selected")
		return
	}
	if !c.readOnly {
		c.doExpunge(tag, false)
	}
	c.resetSelection()
	c.state = stateAuth
	c.ok(tag, "CLOSE completed")
}

// cmdUnselect handles UNSELECT (RFC 3691): it returns to the authenticated state
// WITHOUT expunging \Deleted messages, unlike CLOSE.
func (c *conn) cmdUnselect(tag string) {
	if c.state != stateSelected {
		c.no(tag, "no mailbox selected")
		return
	}
	c.resetSelection()
	c.state = stateAuth
	c.ok(tag, "UNSELECT completed")
}

// refuseOverQuota answers tag with NO [OVERQUOTA] (RFC 9208 4.3) and reports true
// when st, the store a command would add messages to, is past its receive quota:
// once a mailbox is full nothing new may be put in it, from delivery or from a
// client. A store that cannot report its usage refuses the command as failed.
func (c *conn) refuseOverQuota(tag string, st *objectstore.Store) bool {
	if c.archStore != nil && st == c.archStore {
		return c.refuseArchiveOverQuota(tag, st)
	}
	if st == c.st && c.refuseOrgStorageOverQuota(tag) {
		return true
	}
	over, err := st.OverReceiveQuota()
	switch {
	case err != nil:
		c.no(tag, "cannot read the mailbox quota")
		return true
	case over:
		c.no(tag, "[OVERQUOTA] mailbox is over its quota")
		return true
	}
	return false
}

// destUIDValidity reads UIDVALIDITY for a UIDPLUS response code, recording
// any failure instead of silently emitting a zero validity.
func (c *conn) destUIDValidity(st *objectstore.Store, fid int64) (uint32, bool) {
	uidv, err := st.UIDValidity(fid)
	if err != nil {
		c.event(logging.LevelError, "uidplus.uidvalidity.fail", logging.Fields{"folder": fid, "error": err.Error()})
		return 0, false
	}
	return uidv, true
}

// replyCopyOK completes a COPY command, carrying [COPYUID ...] when messages
// were copied and destination UIDVALIDITY is readable.
func (c *conn) replyCopyOK(tag, verb string, tgt appendTarget, srcUIDs, dstUIDs []uint32) {
	if len(srcUIDs) > 0 {
		if uidv, ok := c.targetUIDValidity(tgt); ok {
			c.ok(tag, fmt.Sprintf("[COPYUID %d %s %s] %s completed", uidv, uidList(srcUIDs), uidList(dstUIDs), verb))
			return
		}
	}
	c.ok(tag, verb+" completed")
}

// cmdCopy handles COPY and (byUID) UID COPY: it copies the addressed messages
// into another mailbox, preserving their flags and internal dates.
func (c *conn) cmdCopy(tag string, args []token, byUID bool) {
	if c.state != stateSelected {
		c.no(tag, "no mailbox selected")
		return
	}
	set, tgt, ok := c.copyMoveDest(tag, "COPY", args, byUID)
	if !ok {
		return
	}
	if !tgt.remote && c.refuseOverQuota(tag, tgt.st) {
		return
	}
	matched := c.countMatchingSelected(set, byUID)
	if limit := c.messageLimitCap(); limit > 0 && len(matched) > limit {
		lastUID := lowestTopUID(c.sel.msgs, matched, limit)
		c.no(tag, messageLimitReply(limit, lastUID, copyMoveVerb("COPY", byUID), "Too many messages to copy, try a smaller set"))
		return
	}
	srcUIDs, dstUIDs, err := c.copyIndicesToTarget(tag, matched, tgt)
	if err != nil {
		c.no(tag, copyTargetErrText(err, "copy failed"))
		return
	}
	c.triggerIMAPSieveTarget("COPY", tgt, dstUIDs)
	c.auditMailboxAction(directory.MailboxAuditActionMove, map[string]any{
		"folder":      c.sel.path,
		"destination": strconv.FormatInt(tgt.fid, 10),
		"count":       len(srcUIDs),
		"op":          "copy",
	})
	c.syncNotifyAfterSelfMutation()
	verb := "COPY"
	if byUID {
		verb = "UID COPY"
	}
	c.replyCopyOK(tag, verb, tgt, srcUIDs, dstUIDs)
}

func (c *conn) copyMoveDest(tag, verb string, args []token, byUID bool) (seqSet, appendTarget, bool) {
	if len(args) < 2 {
		c.bad(tag, verb+" requires a sequence set and a mailbox")
		return seqSet{}, appendTarget{}, false
	}
	set, ok := c.parseTaggedSeqArg(tag, args[0], byUID)
	if !ok {
		return seqSet{}, appendTarget{}, false
	}
	rawDest, ok := args[1].str()
	if !ok {
		c.bad(tag, verb+" requires a mailbox name")
		return seqSet{}, appendTarget{}, false
	}
	dest, ok := c.decodeMailboxName(rawDest)
	if !ok {
		c.no(tag, "invalid mailbox name")
		return seqSet{}, appendTarget{}, false
	}
	tgt, ok, errText := c.resolveAppendDestTarget(dest)
	if !ok {
		c.no(tag, errText)
		return seqSet{}, appendTarget{}, false
	}
	return set, tgt, true
}

// cmdMove handles MOVE and (byUID) UID MOVE (RFC 6851): it copies the addressed
// messages into another mailbox and removes them from the source. It reuses the
// COPY path (so a cross-store move to/from a public folder works) plus the
// soft-delete dumpster. Per RFC 6851 the UID mapping is reported in an untagged OK
// [COPYUID ...] before an untagged EXPUNGE for each removed source message.
func (c *conn) cmdMove(tag string, args []token, byUID bool) {
	if c.state != stateSelected {
		c.no(tag, "no mailbox selected")
		return
	}
	if c.readOnly {
		c.no(tag, "mailbox is read-only")
		return
	}
	set, tgt, ok := c.moveTargetDest(tag, args, byUID)
	if !ok {
		return
	}

	verb := copyMoveVerb("MOVE", byUID)
	// First pass: copy each matching message to the destination (highest UIDs first under MESSAGELIMIT).
	idxs, lastUID, limited := capIndicesDesc(c.sel.msgs, c.countMatchingSelected(set, byUID), c.messageLimitCap())
	srcUIDs, dstUIDs, err := c.copyIndicesToTarget(tag, idxs, tgt)
	if err != nil {
		c.no(tag, copyTargetErrText(err, "move failed"))
		return
	}
	if len(srcUIDs) == 0 {
		c.ok(tag, verb+" completed")
		return
	}
	c.triggerIMAPSieveTarget("COPY", tgt, dstUIDs)

	if uidv, ok := c.targetUIDValidity(tgt); ok {
		c.untagged("OK [COPYUID %d %s %s]", uidv, uidList(srcUIDs), uidList(dstUIDs))
	}
	failed := c.expungeMoved(tag, srcUIDs)
	c.auditMailboxAction(directory.MailboxAuditActionMove, map[string]any{
		"folder":      c.sel.path,
		"destination": strconv.FormatInt(tgt.fid, 10),
		"count":       len(srcUIDs),
	})
	c.flush()
	c.syncNotifyAfterSelfMutation()
	c.answerExpungeWithLimit(tag, verb, failed, lastUID, limited)
}

func (c *conn) moveTargetDest(tag string, args []token, byUID bool) (seqSet, appendTarget, bool) {
	set, tgt, ok := c.copyMoveDest(tag, "MOVE", args, byUID)
	if !ok {
		return seqSet{}, appendTarget{}, false
	}
	if !tgt.remote && tgt.st != c.curStore() && c.refuseOverQuota(tag, tgt.st) {
		return seqSet{}, appendTarget{}, false
	}
	return set, tgt, true
}

func (c *conn) copyToDest(set seqSet, byUID bool, destStore *objectstore.Store, destFID int64) (srcUIDs, dstUIDs []uint32, ok bool) {
	return c.copyToTarget(set, byUID, appendTarget{st: destStore, fid: destFID})
}

func (c *conn) copyToTarget(set seqSet, byUID bool, tgt appendTarget) (srcUIDs, dstUIDs []uint32, ok bool) {
	srcUIDs, dstUIDs, err := c.copyToTargetWithErr("", set, byUID, tgt)
	return srcUIDs, dstUIDs, err == nil
}

func (c *conn) copyToTargetWithErr(tag string, set seqSet, byUID bool, tgt appendTarget) (srcUIDs, dstUIDs []uint32, err error) {
	return c.copyIndicesToTarget(tag, c.countMatchingSelected(set, byUID), tgt)
}

func (c *conn) copyIndicesToTarget(tag string, idxs []int, tgt appendTarget) (srcUIDs, dstUIDs []uint32, err error) {
	crossOwnStore := !tgt.remote && !c.selRemotePub && !c.selPublic && !tgt.isPublic && c.curStore() != tgt.st
	pr := newProgressReporter(c, tag, len(idxs))
	for pos, i := range idxs {
		pr.tick(pos)
		info, copyErr := c.copyOneToTarget(tgt, c.sel.msgs[i], crossOwnStore)
		if copyErr != nil {
			c.rollbackTarget(tgt, dstUIDs) // RFC 3501 6.4.7: restore the destination
			return nil, nil, copyErr
		}
		srcUIDs = append(srcUIDs, c.sel.msgs[i].UID)
		dstUIDs = append(dstUIDs, info.UID)
	}
	return srcUIDs, dstUIDs, nil
}

func (c *conn) copyOneToTarget(tgt appendTarget, msg objectstore.MessageInfo, crossOwnStore bool) (objectstore.MessageInfo, error) {
	if crossOwnStore {
		return c.copyCrossStoreMessage(tgt, msg)
	}
	if !tgt.remote && !c.selRemotePub && c.curStore() == tgt.st {
		if tgt.isArchive {
			if err := c.checkStoreQuotaForSize(tgt, msg.Size); err != nil {
				return objectstore.MessageInfo{}, err
			}
		}
		return tgt.st.CopyMessage(c.sel.id, msg.UID, tgt.fid)
	}
	raw, err := c.selGetMessageRaw(msg.UID)
	if err != nil {
		return objectstore.MessageInfo{}, err
	}
	return c.appendToTarget(tgt, raw, msg.InternalDate, msg.Flags)
}

// expungeMoved soft-deletes each moved source message through expungeWhere, so a
// message the store refused keeps its slot, and returns how many were refused.
func (c *conn) expungeMoved(tag string, srcUIDs []uint32) int {
	moved := make(map[uint32]bool, len(srcUIDs))
	for _, uid := range srcUIDs {
		moved[uid] = true
	}
	vanished, failed := c.expungeWhere(tag, func(m objectstore.MessageInfo) bool { return moved[m.UID] }, true)
	if c.useVanished() && len(vanished) > 0 {
		c.untagged("VANISHED %s", esearchSet(vanished)) // RFC 7162 3.2.10 / RFC 9586 3.6
	}
	return failed
}

// cmdAppend handles APPEND: it stores a supplied message into a mailbox with
// optional flags and internal date.
func (c *conn) cmdAppend(tag string, args []token) {
	if c.state == stateNotAuth {
		c.no(tag, "must authenticate first")
		return
	}
	if len(args) < 2 {
		c.bad(tag, "APPEND requires a mailbox and a message")
		return
	}
	tgt, ok := c.resolveAppendTargetDest(tag, args[0])
	if !ok {
		return
	}
	if limit := c.messageLimitCap(); limit > 0 && countAppendGroups(args[1:]) > limit {
		c.no(tag, messageLimitReply(limit, 0, "APPEND", fmt.Sprintf("exceeds the maximum %d-message limit", limit)))
		return
	}

	// MULTIAPPEND (RFC 3502): one APPEND may carry several (flags? date? message)
	// groups. Append each; if any fails, roll back the ones already stored so the
	// command is atomic.
	uids, failure, malformed := c.appendTargetGroups(args[1:], tgt)
	switch {
	case malformed:
		c.bad(tag, failure)
		return
	case failure != "":
		c.no(tag, failure)
		return
	}
	c.triggerIMAPSieveTarget("APPEND", tgt, uids)
	c.notifyMobilePushAppend(tgt)

	if c.sameSelectedTarget(tgt) {
		c.pollOrNotify()
	}
	c.syncNotifyAfterSelfMutation()
	// UIDPLUS (RFC 4315): report the assigned UID(s) so the client need not search
	// for the messages it just uploaded.
	if uidv, ok := c.targetUIDValidity(tgt); ok {
		c.ok(tag, fmt.Sprintf("[APPENDUID %d %s] APPEND completed", uidv, uidList(uids)))
		return
	}
	c.ok(tag, "APPEND completed")
}

func (c *conn) resolveAppendTargetDest(tag string, mailboxTok token) (appendTarget, bool) {
	rawMailbox, ok := mailboxTok.str()
	if !ok {
		c.bad(tag, "APPEND requires a mailbox name")
		return appendTarget{}, false
	}
	mailbox, ok := c.decodeMailboxName(rawMailbox)
	if !ok {
		c.no(tag, "invalid mailbox name")
		return appendTarget{}, false
	}
	tgt, ok, errText := c.resolveAppendDestTarget(mailbox)
	if !ok {
		c.no(tag, errText)
		return appendTarget{}, false
	}
	if !tgt.remote && c.refuseOverQuota(tag, tgt.st) {
		return appendTarget{}, false
	}
	return tgt, true
}

func (c *conn) appendTargetGroups(rest []token, tgt appendTarget) (uids []uint32, failure string, malformed bool) {
	for len(rest) > 0 {
		flags, r2 := appendFlags(rest)
		date, r3 := appendDate(r2)
		payload, nextRest, failMsg, bad := c.consumeAppendLiteral(r3)
		if failMsg != "" {
			c.rollbackTarget(tgt, uids)
			return nil, failMsg, bad
		}
		if int64(len(payload)) > c.srv.EffectiveLiteralLimit() {
			c.rollbackTarget(tgt, uids)
			return nil, "[TOOBIG] Message exceeds APPENDLIMIT", false
		}
		if mta.ScanStored(c.srv.Accounts, c.user, "", []byte(payload), time.Now()) {
			c.rollbackTarget(tgt, uids)
			return nil, "APPEND rejected: a virus was detected", false
		}
		info, err := c.appendToTarget(tgt, []byte(payload), date, flags)
		if err != nil {
			c.rollbackTarget(tgt, uids)
			return nil, copyTargetErrText(err, "APPEND failed"), false
		}
		uids = append(uids, info.UID)
		rest = nextRest
	}
	if len(uids) == 0 {
		return nil, "APPEND requires a message literal", true
	}
	return uids, "", false
}

func (c *conn) consumeAppendLiteral(args []token) (payload string, rest []token, failMsg string, malformed bool) {
	if len(args) >= 4 && args[0].isAtom("UTF8") && args[1].kind == tLParen && args[2].literal && args[3].kind == tRParen {
		if !c.utf8Mode() {
			return "", nil, "[CANNOT] UTF8 APPEND requires ENABLE UTF8=ACCEPT or IMAP4rev2", false
		}
		return args[2].val, args[4:], "", false
	}
	if len(args) < 1 || !args[0].literal {
		return "", nil, "APPEND requires a message literal", true
	}
	return args[0].val, args[1:], "", false
}

// appendFlags consumes an optional leading parenthesized flag list, returning
// the folded flag bits and the remaining tokens.
func appendFlags(args []token) (int64, []token) {
	if len(args) == 0 || args[0].kind != tLParen {
		return 0, args
	}
	names := parenAtoms(args)
	// Skip past the closing ')'.
	depth := 0
	for i, t := range args {
		switch t.kind {
		case tLParen:
			depth++
		case tRParen:
			depth--
			if depth == 0 {
				return applyFlagNames(0, ' ', names), args[i+1:]
			}
		}
	}
	return applyFlagNames(0, ' ', names), nil
}

// appendDate consumes an optional date-time string, returning it (or the
// current time when absent) and the remaining tokens.
func appendDate(args []token) (time.Time, []token) {
	if len(args) >= 2 { // a date-time precedes the message literal
		if s, ok := args[0].str(); ok && !args[0].literal {
			if t, err := time.Parse(appendDateLayout, s); err == nil {
				return t, args[1:]
			}
		}
	}
	return time.Now().UTC(), args
}

// ids renders a space-separated list of numbers for a SEARCH response.
func ids(ns []uint32) string {
	parts := make([]string, len(ns))
	for i, n := range ns {
		parts[i] = fmt.Sprintf("%d", n)
	}
	return strings.Join(parts, " ")
}

// rollbackAppend removes messages a MULTIAPPEND already stored, so a command that
// fails partway leaves the mailbox as it was. A failed rollback leaves the mailbox
// holding messages the client was told did not arrive, so it is recorded.
func (c *conn) rollbackAppend(destStore *objectstore.Store, destFID int64, uids []uint32) {
	for _, u := range uids {
		if rerr := destStore.SoftDeleteMessage(destFID, u); rerr != nil {
			c.event(logging.LevelError, "append.rollback.fail", logging.Fields{
				"folder": destFID,
				"uid":    u,
				"err":    rerr.Error(),
			})
		}
	}
}
