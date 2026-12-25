package imap

import (
	"encoding/base64"
	"math"
	"strconv"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
)

type replaceRequest struct {
	id      uint32
	dest    string
	flags   int64
	date    time.Time
	payload string
}

// cmdReplace handles RFC 8508 REPLACE and (byUID) UID REPLACE: it atomically
// appends one replacement message to the destination mailbox and expunges the
// addressed message from the selected mailbox without emitting STORE replies.
func (c *conn) cmdReplace(tag string, args []token, byUID bool) {
	if c.state != stateSelected || c.sel == nil {
		c.no(tag, "no mailbox selected")
		return
	}
	if c.readOnly {
		c.no(tag, "mailbox is read-only")
		return
	}
	req, ok := c.parseReplaceArgs(tag, args)
	if !ok {
		return
	}
	srcIdx, srcMsg, found := c.findReplaceSource(req.id, byUID)
	if !found {
		c.no(tag, "no such message")
		return
	}
	if !c.canEditSelected(srcMsg) || !c.canDeleteSelected(srcMsg) {
		c.no(tag, "[NOPERM] permission denied")
		return
	}
	tgt, ok, errText := c.resolveAppendDestTarget(req.dest)
	if !ok {
		c.no(tag, errText)
		return
	}
	if !c.validateReplacePayload(tag, tgt, srcMsg, req.payload) {
		return
	}
	c.executeReplace(tag, byUID, tgt, srcIdx, srcMsg, req)
}

func (c *conn) parseReplaceArgs(tag string, args []token) (replaceRequest, bool) {
	if len(args) < 3 {
		c.bad(tag, "REPLACE requires a message id, mailbox, and literal")
		return replaceRequest{}, false
	}
	id, ok := parseReplaceID(args[0])
	if !ok {
		c.bad(tag, "REPLACE requires a single message number or UID")
		return replaceRequest{}, false
	}
	rawDest, ok := args[1].str()
	if !ok {
		c.bad(tag, "REPLACE requires a mailbox name")
		return replaceRequest{}, false
	}
	dest, ok := c.decodeMailboxName(rawDest)
	if !ok {
		c.no(tag, "invalid mailbox name")
		return replaceRequest{}, false
	}
	flags, r2 := appendFlags(args[2:])
	date, r3 := appendDate(r2)
	payload, rest, failMsg, malformed := c.consumeAppendLiteral(r3)
	if failMsg != "" {
		c.replyReplaceParseError(tag, failMsg, malformed)
		return replaceRequest{}, false
	}
	if len(rest) > 0 {
		// RFC 8508 §4.7: REPLACE carries exactly one message literal.
		c.bad(tag, "REPLACE does not accept multiple messages")
		return replaceRequest{}, false
	}
	return replaceRequest{id: id, dest: dest, flags: flags, date: date, payload: payload}, true
}

func (c *conn) replyReplaceParseError(tag, msg string, malformed bool) {
	if malformed {
		c.bad(tag, msg)
		return
	}
	c.no(tag, msg)
}

func parseReplaceID(t token) (uint32, bool) {
	raw, ok := t.str()
	if !ok || raw == "" {
		return 0, false
	}
	n, err := strconv.ParseUint(raw, 10, 32)
	if err != nil || n == 0 {
		return 0, false
	}
	return uint32(n), true
}

func (c *conn) findReplaceSource(id uint32, byUID bool) (int, objectstore.MessageInfo, bool) {
	if !byUID {
		idx := int(id) - 1
		if idx < 0 || idx >= len(c.sel.msgs) {
			return -1, objectstore.MessageInfo{}, false
		}
		return idx, c.sel.msgs[idx], true
	}
	for i := range c.sel.msgs {
		if c.sel.msgs[i].UID == id {
			return i, c.sel.msgs[i], true
		}
	}
	return -1, objectstore.MessageInfo{}, false
}

func (c *conn) validateReplacePayload(tag string, tgt appendTarget, srcMsg objectstore.MessageInfo, payload string) bool {
	addBytes := int64(len(payload))
	if addBytes > c.srv.EffectiveLiteralLimit() {
		c.no(tag, "[TOOBIG] Message exceeds APPENDLIMIT")
		return false
	}
	if !c.checkReplaceQuota(tag, tgt, srcMsg, addBytes) {
		return false
	}
	if mta.ScanStored(c.srv.Accounts, c.user, "", []byte(payload), time.Now()) {
		c.no(tag, "REPLACE rejected: a virus was detected")
		return false
	}
	return true
}

// checkReplaceQuota evaluates RFC 8508 §1/§3.4 net quota impact when replacing
// within the same store so a same-size or shrinking draft update succeeds at
// quota ceiling, while falling back to standard destination quota across stores.
func (c *conn) checkReplaceQuota(tag string, tgt appendTarget, srcMsg objectstore.MessageInfo, addBytes int64) bool {
	if tgt.remote {
		return true
	}
	if tgt.st == c.st && addBytes > srcMsg.Size && c.refuseOrgStorageOverQuota(tag) {
		return false
	}
	if c.selRemotePub || tgt.st != c.curStore() {
		if err := c.checkStoreQuotaForSize(tgt, addBytes); err != nil {
			c.no(tag, copyTargetErrText(err, "cannot read the mailbox quota"))
			return false
		}
		return true
	}
	return c.checkSameStoreReplaceQuota(tag, tgt, srcMsg, addBytes)
}

func (c *conn) checkSameStoreReplaceQuota(tag string, tgt appendTarget, srcMsg objectstore.MessageInfo, addBytes int64) bool {
	limit, err := c.destQuotaBytesForAppend(tgt)
	if err != nil {
		c.no(tag, "cannot read the mailbox quota")
		return false
	}
	if limit <= 0 {
		return true
	}
	used, err := tgt.st.MailboxSize()
	if err != nil {
		c.no(tag, "cannot read the mailbox quota")
		return false
	}
	if used-srcMsg.Size+addBytes > limit {
		c.no(tag, "[OVERQUOTA] mailbox is over its quota")
		return false
	}
	return true
}

func (c *conn) refuseOrgStorageOverQuota(tag string) bool {
	if c.srv == nil || c.user == "" {
		return false
	}
	checker, ok := c.srv.Accounts.(directory.OrgStorageChecker)
	if !ok {
		return false
	}
	over, err := checker.IsOrgOverStorageLimit(c.user)
	if err != nil {
		c.event(logging.LevelWarn, "org.storage.check.fail", logging.Fields{"error": err.Error()})
		return false
	}
	if over {
		c.no(tag, "[OVERQUOTA] organization storage quota exceeded")
		return true
	}
	return false
}

func (c *conn) appendReplaceTarget(tgt appendTarget, raw []byte, date time.Time, flags int64) (objectstore.MessageInfo, error) {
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
		return objectstore.MessageInfo{
			UID:          resp.UID,
			ID:           resp.ID,
			InternalDate: date.UTC(),
			Size:         int64(len(raw)),
			Flags:        flags,
		}, nil
	}
	if tgt.isPublic {
		return tgt.st.AppendPost(tgt.fid, raw, date, flags, objectstore.PostMeta{CreatorEmail: c.user})
	}
	return tgt.st.AppendMessage(tgt.fid, raw, date, flags)
}

func (c *conn) executeReplace(tag string, byUID bool, tgt appendTarget, srcIdx int, srcMsg objectstore.MessageInfo, req replaceRequest) {
	newInfo, err := c.appendReplaceTarget(tgt, []byte(req.payload), req.date, req.flags)
	if err != nil {
		c.no(tag, copyTargetErrText(err, "REPLACE failed"))
		return
	}
	if err := c.selSoftDelete(srcMsg.UID); err != nil {
		c.rollbackTarget(tgt, []uint32{newInfo.UID})
		c.no(tag, "REPLACE failed")
		return
	}
	c.emitReplaceResponses(tag, byUID, tgt, srcIdx, srcMsg, newInfo)
	// RFC 8508 §4.4: REPLACE invokes IMAPSieve with imap.cause "APPEND" only.
	c.triggerIMAPSieveTarget("APPEND", tgt, []uint32{newInfo.UID})
	c.notifyMobilePushAppend(tgt)
	c.syncNotifyAfterSelfMutation()
}

func (c *conn) emitReplaceResponses(tag string, byUID bool, tgt appendTarget, srcIdx int, srcMsg, newInfo objectstore.MessageInfo) {
	// RFC 8508 §4.3: emit untagged APPENDUID before EXISTS/EXPUNGE.
	if uidv, ok := c.targetUIDValidity(tgt); ok {
		c.untagged("OK [APPENDUID %d %d] Replacement Message ready", uidv, newInfo.UID)
	}
	if c.sameSelectedTarget(tgt) {
		c.sel.msgs = append(c.sel.msgs, newInfo)
		c.untagged("%d EXISTS", len(c.sel.msgs))
		if !c.imap4rev2 {
			c.untagged("0 RECENT")
		}
	}
	c.sel.msgs = append(c.sel.msgs[:srcIdx], c.sel.msgs[srcIdx+1:]...)
	if c.useVanished() {
		c.untagged("VANISHED %d", srcMsg.UID)
	} else {
		c.untagged("%d EXPUNGE", srcIdx+1)
	}
	verb := "REPLACE"
	if byUID {
		verb = "UID REPLACE"
	}
	c.ok(tag, verb+" completed")
}
