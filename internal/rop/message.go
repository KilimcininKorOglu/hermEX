package rop

import (
	"strconv"

	"hermex/internal/directory"
	"slices"

	"hermex/internal/ext"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

// TYPED_STRING string types ([MS-OXCDATA] 2.11.4 / p_typed_str).
const (
	stringTypeEmpty   uint8 = 0x1
	stringTypeUnicode uint8 = 0x4
)

// pushTypedString writes a TYPED_STRING: a 1-byte type then, for UNICODE, the
// UTF-16LE string. An empty value is encoded as EMPTY (present but empty) with
// no body, matching the reference rop_openmessage, which uses EMPTY rather than
// NONE for an absent subject prefix / normalized subject.
func pushTypedString(out *ext.Push, s string) {
	if s == "" {
		out.Uint8(stringTypeEmpty)
		return
	}
	out.Uint8(stringTypeUnicode)
	out.Unicode(s)
}

// stringProp returns a string-typed property value, or "" when absent.
func stringProp(pv mapi.PropertyValues, tag mapi.PropTag) string {
	if v, ok := pv.Get(tag); ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

// ropOpenMessage handles RopOpenMessage ([MS-OXCMSG] 2.2.3.1): it resolves the
// message entry id, registers a message object, and writes the open response,
// the subject TYPED_STRINGs and (v1) an empty recipient table. The 64-bit
// MessageId is an EID whose global-counter value is the objectstore id; the
// FolderId is informational since message ids are store-global.
// pullOpenMessageRequest reads a RopOpenMessage request. The code page, the
// FolderId and the open-mode flags are discarded: the session speaks Unicode,
// the real parent folder is resolved from the store, and v1 opens every message
// the same way.
func pullOpenMessageRequest(p *ext.Pull) (ohindex uint8, messageEID uint64, ok bool) {
	ohindex, e1 := p.Uint8()     // OutputHandleIndex
	e2 := p.Skip(2)              // Cpid
	e3 := p.Skip(8)              // FolderId
	e4 := p.Skip(1)              // OpenModeFlags
	messageEID, e5 := p.Uint64() // MessageId
	return ohindex, messageEID, e1 == nil && e2 == nil && e3 == nil && e4 == nil && e5 == nil
}

// authorizeOpenMessage resolves the message's real parent folder and gates the
// read on it, returning that folder id.
//
// A delegate may read a message only with ReadAny on its REAL parent folder,
// resolved from the store, never the wire FolderId, which is informational and
// could name a folder the caller can read to reach one they cannot. The lookup
// also serves as the existence check, so an owner, who is unrestricted, sees
// identical behaviour. ok is false when the response was already written.
func (s *Session) authorizeOpenMessage(out *ext.Push, parent *object, ohindex uint8, msgID int64) (int64, bool) {
	parentFID, err := parent.store.MessageFolder(msgID)
	if err != nil {
		writeErr(out, ropOpenMessage, ohindex, ecNotFound)
		return 0, false
	}
	allowed, err := s.authorize(parent.store, parentFID, mapi.FrightsReadAny)
	if err != nil {
		writeErr(out, ropOpenMessage, ohindex, ecError)
		return 0, false
	}
	if !allowed {
		s.logAuthzDeny(ropOpenMessage, parent.store, parentFID, mapi.FrightsReadAny)
		writeErr(out, ropOpenMessage, ohindex, ecAccessDenied)
		return 0, false
	}
	if denyCode := s.checkDelegatePrivateOpen(parent.store, msgID, parentFID); denyCode != 0 {
		writeErr(out, ropOpenMessage, ohindex, denyCode)
		return 0, false
	}
	return parentFID, true
}

func (s *Session) checkDelegatePrivateOpen(store *objectstore.Store, msgID, parentFID int64) uint32 {
	caller, delegate := s.delegateCallers[store]
	if !delegate {
		return 0
	}
	priv, err := ropIsPrivateMessage(store, msgID)
	if err != nil {
		return ecError
	}
	if !priv {
		return 0
	}
	allowed, err := store.DelegateCanViewPrivate(caller)
	if err != nil {
		return ecError
	}
	if !allowed {
		s.logAuthzDeny(ropOpenMessage, store, parentFID, mapi.FrightsReadAny)
		return ecAccessDenied
	}
	return 0
}

func ropIsPrivateMessage(store *objectstore.Store, msgID int64) (bool, error) {
	props, err := store.GetMessageProperties(msgID, mapi.PrSensitivity)
	if err != nil {
		return false, err
	}
	raw, ok := props.Get(mapi.PrSensitivity)
	if !ok {
		return false, nil
	}
	n, ok := raw.(int32)
	return ok && n >= 2, nil
}

func (s *Session) ropOpenMessage(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	ohindex, messageEID, framed := pullOpenMessageRequest(p)
	if !framed {
		return false
	}
	parent := s.get(handleAt(handles, hindex))
	if parent == nil || parent.store == nil {
		writeErr(out, ropOpenMessage, ohindex, ecError)
		return true
	}
	// #nosec G115 -- a store id crosses SQLite's signed 64-bit column; both widths hold the same bits and the value round-trips exactly
	msgID := int64(mapi.EID(messageEID).GCValue())
	parentFID, ok := s.authorizeOpenMessage(out, parent, ohindex, msgID)
	if !ok {
		return true
	}
	msg, err := parent.store.OpenMessage(msgID)
	if err != nil {
		writeErr(out, ropOpenMessage, ohindex, ecNotFound)
		return true
	}
	// folderID caches the message's real parent folder so a later write on this
	// handle (SetProperties, SaveChanges, …) authorizes against the right folder's
	// permissions without re-resolving it.
	// The body is encoded before the handle is allocated, so a message whose
	// recipient table does not encode answers ecError without leaving an open
	// handle the client was never told about.
	body := ext.NewPush(out.Flags())
	body.Uint8(0) // HasNamedProperties (v1 advertises none)
	pushTypedString(body, stringProp(msg.Props, mapi.PrSubjectPrefix))
	pushTypedString(body, stringProp(msg.Props, mapi.PrNormalizedSubject))
	if err := writeRecipientTable(body, msg.Recipients); err != nil {
		writeErr(out, ropOpenMessage, ohindex, ecError)
		return true
	}
	openedCN, cnErr := parent.store.MessageChangeNumber(msgID)
	if cnErr != nil {
		parent.store.LogSwallowedError("rop.open_message_cn", cnErr)
	}
	h := s.alloc(&object{
		kind:        kindMessage,
		store:       parent.store,
		messageID:   msgID,
		openedCN:    openedCN,
		folderID:    parentFID,
		readOverlay: s.messageReadOverlay(parent.store, msgID),
	})
	setHandle(handles, ohindex, h)

	out.Uint8(ropOpenMessage)
	out.Uint8(ohindex)
	out.Uint32(ecSuccess)
	out.Raw(body.Bytes())
	s.auditROPMailboxAction(parent.store, directory.MailboxAuditActionRead, map[string]any{
		"message_id": strconv.FormatInt(msgID, 10),
		"subject":    stringProp(msg.Props, mapi.PrNormalizedSubject),
		"folder":     strconv.FormatInt(parentFID, 10),
	})
	return true
}

// readMessageProps returns the requested properties of an object: a message, an
// embedded message, a message being composed, an attachment, a folder or the
// logon's store. An
// opened store message reads from the store and then overlays its buffered edits
// so a read reflects the open working copy (MAPI's read-your-writes contract: a
// SetProperties/DeleteProperties before SaveChangesMessage is visible to a
// GetProperties on the same handle). An embedded message reads from the in-memory
// message imported from its parent attachment's encapsulated bytes. An empty tag
// list returns the full bag (matching GetMessageProperties). The bool reports
// whether the object is a readable message kind.
func (o *object) readMessageProps(tags ...mapi.PropTag) (mapi.PropertyValues, bool, error) {
	switch o.kind {
	case kindMessage:
		if o.store == nil {
			return nil, false, nil
		}
		props, err := messageProps(o.store, o.messageID, tags)
		if err != nil {
			return nil, true, err
		}
		if o.readOverlay != nil {
			o.readOverlay(&props)
		}
		return o.applyPending(props, tags), true, nil
	case kindEmbedded, kindNewMessage, kindAttachment:
		bag, ok := o.memoryProps()
		if !ok {
			return nil, false, nil
		}
		if o.kind == kindAttachment {
			bag = withRecordKey(bag, o.attachPos)
		}
		return selectProps(bag, tags), true, nil
	case kindAttachWrite:
		return o.readAttachWriteProps(tags)
	}
	return o.readContainerProps(tags)
}

// memoryProps returns the property bag of an object held in memory: an embedded
// message, a message being composed, or an opened attachment. The bool is false
// when the object carries no bag.
func (o *object) memoryProps() (mapi.PropertyValues, bool) {
	switch o.kind {
	case kindEmbedded:
		if o.embedded == nil || o.embedded.msg == nil {
			return nil, false
		}
		return o.embedded.msg.Props, true
	case kindNewMessage:
		if o.newMsg == nil {
			return nil, false
		}
		return o.newMsg.props, true
	}
	return o.attachProps, true
}

// withRecordKey returns a copy of an opened attachment's bag carrying the record
// key its attachment table row reports. The key is computed on every read and
// never enters the bag itself, which a copy would otherwise carry into another
// attachment and save there under the wrong position.
func withRecordKey(bag mapi.PropertyValues, pos int) mapi.PropertyValues {
	out := slices.Clone(bag)
	out.Set(mapi.PrRecordKey, attachmentRecordKey(pos))
	return out
}

// readAttachWriteProps returns the requested properties of a created attachment
// being filled: its saved properties (the staged compose attachment, or its store
// row) with the buffered edits laid over them, so a read reflects the working
// copy before SaveChangesAttachment, as it does for an opened message.
func (o *object) readAttachWriteProps(tags []mapi.PropTag) (mapi.PropertyValues, bool, error) {
	aw := o.attachW
	if aw == nil {
		return nil, false, nil
	}
	var base mapi.PropertyValues
	if aw.inMem != nil {
		base = aw.inMem.props
	} else {
		if o.store == nil {
			return nil, false, nil
		}
		stored, err := o.store.GetAttachmentProperties(aw.attachmentID)
		if err != nil {
			return nil, true, err
		}
		base = stored
	}
	props := slices.Clone(base)
	for _, t := range aw.pendingDeletes {
		props = removeTag(props, t)
	}
	for _, pv := range aw.pending {
		props.Set(pv.Tag, pv.Value)
	}
	return selectProps(props, tags), true, nil
}

// readContainerProps returns the requested properties of a folder or of the store
// a logon opened ([MS-OXCFOLD] 2.2.2, [MS-OXCSTOR] 2.2.2). The bool is false for
// any other object kind.
func (o *object) readContainerProps(tags []mapi.PropTag) (mapi.PropertyValues, bool, error) {
	if o.store == nil {
		return nil, false, nil
	}
	switch o.kind {
	case kindFolder:
		props, err := folderProps(o.store, o.folderID, tags, o.rights)
		return props, true, err
	case kindLogon:
		props, err := storeProps(o.store, tags, o.logon)
		return props, true, err
	}
	return nil, false, nil
}

// applyPending overlays an opened message's buffered edits onto a freshly read
// store property bag so a read reflects the working copy: a buffered delete drops
// its tag, a buffered set overrides (or adds) its value. tags is the read's
// requested tag filter (empty = all); a buffered set is surfaced only when it
// falls within that filter, matching how the store read itself narrows. After fix
// of the set/delete buffers, the two are mutually exclusive per tag, so the order
// (deletes then sets) is incidental.
func (o *object) applyPending(props mapi.PropertyValues, tags []mapi.PropTag) mapi.PropertyValues {
	if len(o.pendingDeletes) == 0 && len(o.pendingProps) == 0 {
		return props
	}
	for _, t := range o.pendingDeletes {
		props = removeTag(props, t)
	}
	for _, pv := range o.pendingProps {
		if len(tags) == 0 || slices.Contains(tags, pv.Tag) {
			props.Set(pv.Tag, pv.Value)
		}
	}
	return props
}

// selectProps narrows a property bag to the requested tags, keeping only the ones
// present; an empty tag list returns the whole bag. It mirrors the store's
// GetMessageProperties shape so the read ROPs treat an in-memory embedded message
// the same as a stored one.
func selectProps(all mapi.PropertyValues, tags []mapi.PropTag) mapi.PropertyValues {
	if len(tags) == 0 {
		return all
	}
	var out mapi.PropertyValues
	for _, t := range tags {
		if v, ok := all.Get(t); ok {
			out.Set(t, v)
		}
	}
	return out
}

// ropGetPropertiesSpecific handles RopGetPropertiesSpecific ([MS-OXCPRPT]
// 2.2.2.10): it returns the requested columns of the open message as a single
// PROPERTY_ROW.
func (s *Session) ropGetPropertiesSpecific(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	e1 := p.Skip(2) // PropertySizeLimit
	e2 := p.Skip(2) // WantUnicode
	cols, e3 := p.PropTags()
	if e1 != nil || e2 != nil || e3 != nil {
		return false
	}
	msg := s.get(handleAt(handles, hindex))
	if msg == nil {
		writeErr(out, ropGetPropertiesSpecific, hindex, ecError)
		return true
	}
	props, ok, err := msg.readMessageProps(cols...)
	if !ok || err != nil {
		writeErr(out, ropGetPropertiesSpecific, hindex, notFoundOrError(err))
		return true
	}
	props = s.appendSynthesizedDRMLicense(msg, cols, props)
	// Build the row first so a serialization failure does not leave a partial
	// response after the header.
	row := ext.NewPush(ext.FlagUTF16)
	if err := buildGetPropsRow(row, cols, props); err != nil {
		writeErr(out, ropGetPropertiesSpecific, hindex, ecError)
		return true
	}
	out.Uint8(ropGetPropertiesSpecific)
	out.Uint8(hindex)
	out.Uint32(ecSuccess)
	out.Raw(row.Bytes())
	return true
}

// ropGetPropertiesAll handles RopGetPropertiesAll ([MS-OXCPRPT] 2.2.2.9): it
// returns the open message's full property bag as a TPROPVAL_ARRAY. v1 does not
// honor the size limit (large body properties are returned inline).
func (s *Session) ropGetPropertiesAll(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	e1 := p.Skip(2) // PropertySizeLimit
	e2 := p.Skip(2) // WantUnicode
	if e1 != nil || e2 != nil {
		return false
	}
	msg := s.get(handleAt(handles, hindex))
	if msg == nil {
		writeErr(out, ropGetPropertiesAll, hindex, ecError)
		return true
	}
	props, ok, err := msg.readMessageProps()
	if !ok || err != nil {
		writeErr(out, ropGetPropertiesAll, hindex, notFoundOrError(err))
		return true
	}
	props = s.appendSynthesizedDRMLicense(msg, nil, props)
	body := ext.NewPush(ext.FlagUTF16)
	if err := body.PropertyValues(props); err != nil {
		writeErr(out, ropGetPropertiesAll, hindex, ecError)
		return true
	}
	out.Uint8(ropGetPropertiesAll)
	out.Uint8(hindex)
	out.Uint32(ecSuccess)
	out.Raw(body.Bytes())
	return true
}

// ropGetPropertiesList handles RopGetPropertiesList ([MS-OXCPRPT] 2.2.2.12): it
// returns the tags of every property the object holds, as a count followed by
// the tags. The request carries no body after the handle index.
func (s *Session) ropGetPropertiesList(_ *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	obj := s.get(handleAt(handles, hindex))
	if obj == nil {
		writeErr(out, ropGetPropertiesList, hindex, ecError)
		return true
	}
	props, ok, err := obj.readMessageProps()
	if !ok || err != nil {
		writeErr(out, ropGetPropertiesList, hindex, notFoundOrError(err))
		return true
	}
	tags := make([]mapi.PropTag, 0, len(props))
	for _, pv := range props {
		tags = append(tags, pv.Tag)
	}
	body := ext.NewPush(ext.FlagUTF16)
	if err := body.PropTags(tags); err != nil {
		writeErr(out, ropGetPropertiesList, hindex, ecError)
		return true
	}
	out.Uint8(ropGetPropertiesList)
	out.Uint8(hindex)
	out.Uint32(ecSuccess)
	out.Raw(body.Bytes())
	return true
}

func (s *Session) messageReadOverlay(store *objectstore.Store, msgID int64) func(*mapi.PropertyValues) {
	if store == nil || !store.IsPublic() || s.mailbox == "" {
		return nil
	}
	return func(props *mapi.PropertyValues) {
		read, err := s.readPublicMessageState(store, msgID)
		if err != nil {
			return
		}
		applyPublicReadOverlay(props, read)
	}
}

func applyPublicReadOverlay(props *mapi.PropertyValues, read bool) {
	raw, ok := props.Get(mapi.PrMessageFlags)
	if !ok {
		return
	}
	flags, isInt := raw.(int32)
	if !isInt {
		return
	}
	if read {
		flags |= mapi.MsgFlagRead
	} else {
		flags &^= mapi.MsgFlagRead
	}
	props.Set(mapi.PrMessageFlags, flags)
}
