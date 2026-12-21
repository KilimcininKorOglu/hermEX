package rop

import (
	"errors"
	"time"

	"hermex/internal/ext"
	"hermex/internal/irm"
	"hermex/internal/mapi"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
)

// readableMessage reports whether a handle is a message whose attachments and
// property streams can be read: an opened store message, or an embedded message
// opened over an attachment's encapsulated bytes.
func readableMessage(o *object) bool {
	return o != nil && (o.kind == kindMessage || o.kind == kindEmbedded)
}

// messageAttachmentBags reads a message's attachments as their property bags. A
// stored message exposes attachments through the re-synthesized message; an
// embedded message reads them from its in-memory imported message. PR_ATTACH_NUM
// (the row index) is synthesized by the table/open layer, not stored.
func messageAttachmentBags(o *object) ([]mapi.PropertyValues, error) {
	var attachments []oxcmail.Attachment
	switch o.kind {
	case kindEmbedded:
		if o.embedded == nil || o.embedded.msg == nil {
			return nil, nil
		}
		attachments = o.embedded.msg.Attachments
	default:
		msg, err := o.store.OpenMessage(o.messageID)
		if err != nil {
			return nil, err
		}
		attachments = msg.Attachments
	}
	bags := make([]mapi.PropertyValues, len(attachments))
	for i := range attachments {
		bags[i] = attachments[i].Props
	}
	return bags, nil
}

// resolveAttachment finds the attachment bag a client's AttachmentId addresses.
// AttachmentId is the stored PidTagAttachNumber, which is stable across sibling
// deletes; the match is therefore by that property, not by row position. When no
// bag carries a stored number (legacy data predating stored attach numbers),
// AttachmentId is treated as the row ordinal, the same fallback the attachment
// table's column synthesis uses, so the two read paths agree. It also reports the
// bag's position among the message's attachments.
func resolveAttachment(bags []mapi.PropertyValues, attachID uint32) (mapi.PropertyValues, int, bool) {
	anyNumbered := false
	for i, b := range bags {
		if v, ok := b.Get(mapi.PrAttachNum); ok {
			anyNumbered = true
			// #nosec G115 -- the signed and unsigned views of the same 32 bits
			if n, ok := v.(int32); ok && uint32(n) == attachID {
				return b, i, true
			}
		}
	}
	if !anyNumbered && int(attachID) < len(bags) {
		return bags[attachID], int(attachID), true
	}
	return nil, 0, false
}

// ropGetAttachmentTable handles RopGetAttachmentTable ([MS-OXCMSG] 2.2.3.18): it
// snapshots the message's attachments into a new attachment table. The response
// is the bare header, the client reads the rows with QueryRows (the row count
// is not in the open response, unlike the contents/hierarchy tables).
func (s *Session) ropGetAttachmentTable(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	ohindex, e1 := p.Uint8() // OutputHandleIndex
	e2 := p.Skip(1)          // TableFlags
	if e1 != nil || e2 != nil {
		return false
	}
	msg := s.get(handleAt(handles, hindex))
	if !readableMessage(msg) || msg.store == nil {
		writeErr(out, ropGetAttachmentTable, ohindex, ecError)
		return true
	}
	bags, err := messageAttachmentBags(msg)
	if err != nil {
		writeErr(out, ropGetAttachmentTable, ohindex, ecError)
		return true
	}
	h := s.alloc(&object{
		kind:  kindTable,
		store: msg.store,
		table: &tableState{kind: tableAttachment, attachments: bags},
	})
	setHandle(handles, ohindex, h)

	out.Uint8(ropGetAttachmentTable)
	out.Uint8(ohindex)
	out.Uint32(ecSuccess)
	return true
}

// ropOpenAttachment handles RopOpenAttachment ([MS-OXCMSG] 2.2.3.20): it opens
// the attachment whose PR_ATTACH_NUM (the index the attachment table reports)
// matches AttachmentId, registering an attachment object over its property bag.
// The response is the bare header; the attachment's data is read via OpenStream
// on PrAttachDataBin.
func (s *Session) ropOpenAttachment(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	ohindex, e1 := p.Uint8()   // OutputHandleIndex
	e2 := p.Skip(1)            // OpenAttachmentFlags
	attachID, e3 := p.Uint32() // AttachmentId (= PR_ATTACH_NUM)
	if e1 != nil || e2 != nil || e3 != nil {
		return false
	}
	msg := s.get(handleAt(handles, hindex))
	if !readableMessage(msg) || msg.store == nil {
		writeErr(out, ropOpenAttachment, ohindex, ecError)
		return true
	}
	if ec := s.checkMessageIRMAction(msg, irm.ActionExtract); ec != ecSuccess {
		writeErr(out, ropOpenAttachment, ohindex, ec)
		return true
	}
	bags, err := messageAttachmentBags(msg)
	if err != nil {
		writeErr(out, ropOpenAttachment, ohindex, ecNotFound)
		return true
	}
	bag, pos, ok := resolveAttachment(bags, attachID)
	if !ok {
		writeErr(out, ropOpenAttachment, ohindex, ecNotFound)
		return true
	}
	att := &object{kind: kindAttachment, store: msg.store, attachProps: bag, attachPos: pos}
	bindStoredAttachment(att, msg, attachID)
	h := s.alloc(att)
	setHandle(handles, ohindex, h)

	out.Uint8(ropOpenAttachment)
	out.Uint8(ohindex)
	out.Uint32(ecSuccess)
	return true
}

// bindStoredAttachment records the store row an opened attachment came from, so a
// later write (an embedded message saved back into it) has somewhere to land. A
// parent that is itself an embedded message has no row of its own, and legacy data
// with no stored attach number cannot be resolved to one; both leave attachID 0,
// which keeps the attachment read-only rather than writing to a guessed row.
func bindStoredAttachment(att, parent *object, attachNum uint32) {
	if parent.kind != kindMessage {
		return
	}
	aid, err := parent.store.AttachmentIDByNumber(parent.messageID, attachNum)
	if err != nil {
		return
	}
	att.attachID = aid
	att.attachParent = parent
}

// ropCreateAttachment handles RopCreateAttachment ([MS-OXCMSG] 2.2.3.6): it
// creates a new attachment on the open message and returns its assigned attach
// number. The opening properties the reference stamps on a new attachment are
// applied so the number can be assigned and returned now; the client then fills
// the payload via SetProperties and persists it with SaveChangesAttachment. The
// input handle is the parent message; the output handle receives the attachment
// object. It works on an opened (persisted) message and on a message being
// composed: a compose message not yet saved stages the attachment in memory until
// SaveChangesMessage writes it, while one already saved once has a real row and is
// written through the store like an opened message.
func (s *Session) ropCreateAttachment(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	ohindex, e1 := p.Uint8() // OutputHandleIndex
	if e1 != nil {
		return false
	}
	msg := s.get(handleAt(handles, hindex))
	if msg == nil || msg.store == nil {
		writeErr(out, ropCreateAttachment, ohindex, ecNotSupported)
		return true
	}
	now := mapi.UnixToNTTime(time.Now())

	// Compose message not yet persisted: stage the attachment in memory. The whole
	// message, including its attachments, is written when SaveChangesMessage calls
	// CreateMessage, so the attach number is assigned here (MAX+1, like the store)
	// and the opening properties carried on the in-memory attachment.
	if msg.kind == kindNewMessage && !msg.newMsg.saved {
		nm := msg.newMsg
		num := nextNewAttachNum(nm.attachments)
		na := &newAttachment{attachNum: num, props: mapi.PropertyValues{
			// #nosec G115 -- the signed and unsigned views of the same 32 bits
			{Tag: mapi.PrAttachNum, Value: int32(num)},
			{Tag: mapi.PrRenderingPosition, Value: int32(-1)}, // 0xFFFFFFFF: not rendered in the body
			{Tag: mapi.PrCreationTime, Value: now},
			{Tag: mapi.PrLastModificationTime, Value: now},
		}}
		nm.attachments = append(nm.attachments, na)
		h := s.alloc(&object{
			kind:    kindAttachWrite,
			store:   msg.store,
			attachW: &attachWrite{attachNum: num, inMem: na},
		})
		setHandle(handles, ohindex, h)

		out.Uint8(ropCreateAttachment)
		out.Uint8(ohindex)
		out.Uint32(ecSuccess)
		out.Uint32(num)
		return true
	}

	// Attaching to an existing message modifies it: a delegate needs EditAny on its
	// folder (a compose message trusts the Create gate it was opened with). This is
	// the attachment write's open chokepoint, the attachment handle it returns is
	// then trusted by SaveChangesAttachment.
	if msg.kind == kindMessage && s.denyWrite(out, ropCreateAttachment, ohindex, msg.store, msg.folderID, mapi.FrightsEditAny) {
		return true
	}
	messageID, ok := persistedMessageID(msg)
	if !ok {
		writeErr(out, ropCreateAttachment, ohindex, ecNotSupported)
		return true
	}
	aid, num, ec := createStoredAttachment(msg.store, messageID, now)
	if ec != ecSuccess {
		writeErr(out, ropCreateAttachment, ohindex, ec)
		return true
	}
	h := s.alloc(&object{
		kind:    kindAttachWrite,
		store:   msg.store,
		attachW: &attachWrite{messageID: messageID, attachmentID: aid, attachNum: num},
	})
	setHandle(handles, ohindex, h)

	out.Uint8(ropCreateAttachment)
	out.Uint8(ohindex)
	out.Uint32(ecSuccess)
	out.Uint32(num) // AttachmentID (= PidTagAttachNumber)
	return true
}

// createStoredAttachment adds an empty attachment to a stored message and returns
// its row id and attach number, or the ROP error code: ecQuotaExceeded when the
// mailbox is past its receive quota, since an attachment adds to it.
func createStoredAttachment(st *objectstore.Store, messageID int64, now uint64) (int64, uint32, uint32) {
	over, err := st.OverReceiveQuota()
	if err != nil {
		return 0, 0, ecError
	}
	if over {
		return 0, 0, ecQuotaExceeded
	}
	initial := mapi.PropertyValues{
		{Tag: mapi.PrRenderingPosition, Value: int32(-1)}, // 0xFFFFFFFF: not rendered in the body
		{Tag: mapi.PrCreationTime, Value: now},
		{Tag: mapi.PrLastModificationTime, Value: now},
	}
	aid, num, err := st.CreateAttachment(messageID, initial)
	if err != nil {
		return 0, 0, ecError
	}
	return aid, num, ecSuccess
}

// nextNewAttachNum returns the attach number to assign to a new in-memory
// attachment: one past the highest existing number, mirroring the store's
// per-message MAX(attach_num)+1. A freed highest number can be reused (matching the
// persisted path), while lower numbers stay stable across a sibling delete.
func nextNewAttachNum(atts []*newAttachment) uint32 {
	highest := int64(-1)
	for _, a := range atts {
		if int64(a.attachNum) > highest {
			highest = int64(a.attachNum)
		}
	}
	return uint32(highest + 1)
}

// ropSaveChangesAttachment handles RopSaveChangesAttachment ([MS-OXCMSG] 2.2.3.8):
// it flushes the attachment's buffered properties to its stored row. The handle
// wiring is asymmetric with CreateAttachment and load-bearing: the common-header
// handle resolves the parent MESSAGE, while the body's InputHandleIndex (ihindex2)
// resolves the ATTACHMENT being saved. The save marks the parent message dirty so
// its own SaveChangesMessage advances the change number, an attachment change is
// observed by ICS only through the message's change number, which this ROP does
// not itself bump.
func (s *Session) ropSaveChangesAttachment(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	ihindex2, framed := pullSaveChangesRequest(p)
	if !framed {
		return false
	}
	att, ok := s.openAttachWrite(out, ropSaveChangesAttachment, handles, ihindex2, hindex)
	if !ok {
		return true
	}
	aw := att.attachW
	if s.scanAttachmentContent(aw.pending) {
		writeErr(out, ropSaveChangesAttachment, hindex, ecAccessDenied)
		return true
	}
	if aw.inMem != nil {
		flushComposeAttachment(aw)
		out.Uint8(ropSaveChangesAttachment)
		out.Uint8(hindex)
		out.Uint32(ecSuccess)
		return true
	}
	if err := flushStoredAttachment(att, aw); err != nil {
		writeErr(out, ropSaveChangesAttachment, hindex, ecError)
		return true
	}
	// Mark the parent message (the common-header handle) dirty so SaveChangesMessage
	// bumps its change number even when no top-level property changed.
	if msg := s.get(handleAt(handles, hindex)); msg != nil && msg.kind == kindMessage {
		msg.touched = true
	}

	out.Uint8(ropSaveChangesAttachment)
	out.Uint8(hindex)
	out.Uint32(ecSuccess)
	return true
}

// openAttachWrite resolves a handle to an attachment being written, with its
// write state and store bound.
func (s *Session) openAttachWrite(out *ext.Push, ropID uint8, handles []uint32, hindex, errIndex uint8) (*object, bool) {
	att := s.get(handleAt(handles, hindex))
	if att == nil || att.kind != kindAttachWrite || att.attachW == nil || att.store == nil {
		writeErr(out, ropID, errIndex, ecError)
		return nil, false
	}
	return att, true
}

// flushComposeAttachment merges a compose-time attachment's buffered changes
// into the in-memory attachment. The message (with its attachments) is written
// when its own SaveChangesMessage calls CreateMessage, so there is no store row
// to flush to and no parent change number to bump.
func flushComposeAttachment(aw *attachWrite) {
	for _, tv := range aw.pending {
		aw.inMem.props.Set(tv.Tag, tv.Value)
	}
	for _, t := range aw.pendingDeletes {
		aw.inMem.props = removeTag(aw.inMem.props, t)
	}
	aw.pending = nil
	aw.pendingDeletes = nil
}

// flushStoredAttachment writes a persisted attachment's buffered changes to its
// store row. With nothing buffered it is a no-op success.
func flushStoredAttachment(att *object, aw *attachWrite) error {
	if len(aw.pending) == 0 && len(aw.pendingDeletes) == 0 {
		return nil
	}
	if err := att.store.SetAttachmentProperties(aw.attachmentID, aw.pending, aw.pendingDeletes...); err != nil {
		return err
	}
	aw.pending = nil
	aw.pendingDeletes = nil
	return nil
}

// deleteStoredAttachment removes a persisted message's attachment row and marks
// the message dirty, so a following SaveChangesMessage advances its change
// number. Removing an attachment modifies the message, so a delegate needs
// EditAny on its folder; a compose message trusted its Create gate at open.
// It reports false when the response was already written.
func (s *Session) deleteStoredAttachment(out *ext.Push, msg *object, hindex uint8, attachID uint32) bool {
	if msg.kind == kindMessage && s.denyWrite(out, ropDeleteAttachment, hindex, msg.store, msg.folderID, mapi.FrightsEditAny) {
		return false
	}
	messageID, ok := persistedMessageID(msg)
	if !ok {
		writeErr(out, ropDeleteAttachment, hindex, ecError)
		return false
	}
	if err := msg.store.DeleteAttachment(messageID, attachID); err != nil {
		writeErr(out, ropDeleteAttachment, hindex, notFoundOrError(err))
		return false
	}
	msg.touched = true
	return true
}

// dropStagedAttachment removes a compose message's staged attachment by its
// attach number, reporting whether one matched.
func dropStagedAttachment(nm *newMessageState, attachID uint32) bool {
	for i, a := range nm.attachments {
		if a.attachNum == attachID {
			nm.attachments = append(nm.attachments[:i], nm.attachments[i+1:]...)
			return true
		}
	}
	return false
}

// notFoundOrError maps a store failure to the ROP return code it earns.
func notFoundOrError(err error) uint32 {
	if errors.Is(err, objectstore.ErrNotFound) {
		return ecNotFound
	}
	return ecError
}

// ropDeleteAttachment handles RopDeleteAttachment ([MS-OXCMSG] 2.2.3.7): it
// deletes the attachment the message holds at AttachmentId (its attach number),
// reporting MAPI_E_NOT_FOUND when none exists there. The input handle is the parent
// message; the response is the bare header. On a persisted message it deletes the
// store row and marks the message dirty so a following SaveChangesMessage advances
// the change number; on a compose message not yet saved it drops the staged
// attachment in memory.
func (s *Session) ropDeleteAttachment(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	attachID, e1 := p.Uint32() // AttachmentId (= PidTagAttachNumber)
	if e1 != nil {
		return false
	}
	msg := s.get(handleAt(handles, hindex))
	if msg == nil || msg.store == nil {
		writeErr(out, ropDeleteAttachment, hindex, ecError)
		return true
	}

	// Compose message not yet persisted: drop the staged attachment in memory.
	if msg.kind == kindNewMessage && !msg.newMsg.saved {
		if !dropStagedAttachment(msg.newMsg, attachID) {
			writeErr(out, ropDeleteAttachment, hindex, ecNotFound)
			return true
		}
		out.Uint8(ropDeleteAttachment)
		out.Uint8(hindex)
		out.Uint32(ecSuccess)
		return true
	}
	if !s.deleteStoredAttachment(out, msg, hindex, attachID) {
		return true
	}

	out.Uint8(ropDeleteAttachment)
	out.Uint8(hindex)
	out.Uint32(ecSuccess)
	return true
}

// scanAttachmentContent reports whether the attachment content in props matched a
// virus. A MAPI client writes attachment bytes straight into the mailbox, so
// nothing on the delivery path ever sees them; this is the only point they can be
// scanned. Content that is not being written here (a property-only save) is not
// scanned.
func (s *Session) scanAttachmentContent(props mapi.PropertyValues) bool {
	v, ok := props.Get(mapi.PrAttachDataBin)
	if !ok {
		return false
	}
	blob, ok := v.([]byte)
	if !ok || len(blob) == 0 {
		return false
	}
	name := ""
	if n, ok := props.Get(mapi.PrAttachLongFilename); ok {
		name, _ = n.(string)
	}
	return mta.ScanStored(s.accounts, s.owner, name, blob, time.Now())
}
