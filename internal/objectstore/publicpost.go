package objectstore

import (
	"strings"
	"time"

	"hermex/internal/conversation"
	"hermex/internal/mapi"
	"hermex/internal/oxcmail"
)

// PostMeta supplies MS-OXOPOST metadata applied when posting to a public folder.
type PostMeta struct {
	CreatorEmail string
	ConvTopic    string
	ConvIndex    []byte
	MessageClass string
}

// PostThreadInfo holds ownership and conversation threading fields read from an
// existing message or post in a store.
type PostThreadInfo struct {
	MessageClass  string
	Creator       string
	ConvTopic     string
	ConvIndex     []byte
	InternetMsgID string
	References    string
}

// AppendPost stores a MIME message as an MS-OXOPOST object in folderID,
// stamping PrMessageClass, PrIconIndex (0x00000001), PrConversationTopic,
// PrConversationIndex, PrCreatorName, and PrLastModifierName.
func (s *Store) AppendPost(folderID int64, raw []byte, internalDate time.Time, flags int64, meta PostMeta) (MessageInfo, error) {
	return s.appendWithOverlay(folderID, raw, internalDate, flags, func(msg *oxcmail.Message) {
		applyPostMeta(msg, raw, internalDate, meta)
	})
}

func applyPostMeta(msg *oxcmail.Message, raw []byte, internalDate time.Time, meta PostMeta) {
	cls := strings.TrimSpace(meta.MessageClass)
	if cls == "" {
		cls = "IPM.Post"
	}
	msg.Props.Set(mapi.PrMessageClass, cls)
	msg.Props.Set(mapi.PrIconIndex, int32(1))

	topic := strings.TrimSpace(meta.ConvTopic)
	if topic == "" {
		topic = postConversationTopic(msg.Props)
	}
	if topic != "" {
		msg.Props.Set(mapi.PrConversationTopic, topic)
	}

	idx := meta.ConvIndex
	if len(idx) < 22 {
		convID := conversation.ID(raw)
		idx = conversation.Index(convID, internalDate)
		msg.Props.Set(mapi.PrConversationId, convID)
	}
	msg.Props.Set(mapi.PrConversationIndex, idx)

	creator := normalizeIdentity(meta.CreatorEmail)
	if creator == "" {
		creator = senderIdentity(msg.Props)
	}
	if creator != "" {
		msg.Props.Set(mapi.PrCreatorName, creator)
		msg.Props.Set(mapi.PrLastModifierName, creator)
	}
}

func postConversationTopic(props mapi.PropertyValues) string {
	if s, ok := stringProp(props, mapi.PrNormalizedSubject); ok && strings.TrimSpace(s) != "" {
		return s
	}
	return conversation.NormalizeSubject(projectSubject(props))
}

func normalizeIdentity(addr string) string {
	return strings.ToLower(strings.TrimSpace(addr))
}

func senderIdentity(props mapi.PropertyValues) string {
	for _, tag := range []mapi.PropTag{
		mapi.PrCreatorName,
		mapi.PrSenderSmtpAddress,
		mapi.PrSenderEmailAddress,
		mapi.PrSentRepresentingSmtpAddress,
		mapi.PrSentRepresentingEmailAddress,
	} {
		if v, ok := stringProp(props, tag); ok && strings.TrimSpace(v) != "" {
			return normalizeIdentity(v)
		}
	}
	return ""
}

// UpdatePost updates an existing message's subject, body, and attachments in
// place while preserving its creator, message class, conversation topic/index,
// and Message-ID, then reindexes it for IMAP and webmail visibility.
func (s *Store) UpdatePost(folderID int64, uid uint32, raw []byte, modifierEmail string) (MessageInfo, error) {
	return s.UpdatePostIfMatch(folderID, uid, 0, false, raw, modifierEmail, "publicfolder")
}

// UpdatePostIfMatch updates a public-folder post atomically when expectedCN
// matches (if hasExpected is true) and records an append-only revision entry.
func (s *Store) UpdatePostIfMatch(folderID int64, uid uint32, expectedCN uint64, hasExpected bool, raw []byte, modifierEmail, source string) (MessageInfo, error) {
	curInfo, err := s.MessageByUID(folderID, uid)
	if err != nil {
		return MessageInfo{}, err
	}
	oldMsg, err := s.OpenMessage(curInfo.ID)
	if err != nil {
		return MessageInfo{}, err
	}
	newMsg, err := oxcmail.Import(raw, s.mailImportOptions(curInfo.InternalDate))
	if err != nil {
		return MessageInfo{}, err
	}
	props, deletes := updatedPostPropsAndDeletes(oldMsg.Props, newMsg.Props, modifierEmail)
	meta := RevisionMeta{Actor: modifierEmail, Source: source}
	if _, err := s.ModifyMessagePropertiesIfMatchWithRevision(curInfo.ID, expectedCN, hasExpected, meta, props, deletes...); err != nil {
		return MessageInfo{}, err
	}
	if err := s.replaceMessageAttachments(curInfo.ID, oldMsg.Attachments, newMsg.Attachments); err != nil {
		return MessageInfo{}, err
	}
	return s.ReindexMessage(curInfo.ID)
}

func updatedPostPropsAndDeletes(oldProps, newProps mapi.PropertyValues, modifierEmail string) (mapi.PropertyValues, []mapi.PropTag) {
	contentTags := []mapi.PropTag{
		mapi.PrSubject,
		mapi.PrNormalizedSubject,
		mapi.PrSubjectPrefix,
		mapi.PrBody,
		mapi.PrHTML,
		mapi.PrRTFCompressed,
		mapi.PrInternetCodepage,
	}
	var upserts mapi.PropertyValues
	var deletes []mapi.PropTag
	for _, tag := range contentTags {
		if v, ok := newProps.Get(tag); ok {
			upserts.Set(tag, v)
		} else if oldProps.Has(tag) {
			deletes = append(deletes, tag)
		}
	}
	if v, ok := oldProps.Get(mapi.PrCreatorName); !ok || strings.TrimSpace(stringOf(v)) == "" {
		if fallback := senderIdentity(oldProps); fallback != "" {
			upserts.Set(mapi.PrCreatorName, fallback)
		}
	}
	if mod := normalizeIdentity(modifierEmail); mod != "" {
		upserts.Set(mapi.PrLastModifierName, mod)
	}
	return upserts, deletes
}

func (s *Store) replaceMessageAttachments(msgID int64, oldAtts, newAtts []oxcmail.Attachment) error {
	for i, att := range oldAtts {
		num := attachNumberOrOrdinal(att.Props, i)
		if err := s.DeleteAttachment(msgID, num); err != nil {
			return err
		}
	}
	for _, att := range newAtts {
		if _, _, err := s.CreateAttachment(msgID, att.Props); err != nil {
			return err
		}
	}
	return nil
}

func attachNumberOrOrdinal(props mapi.PropertyValues, ordinal int) uint32 {
	if v, ok := props.Get(mapi.PrAttachNum); ok {
		if n, isInt := v.(int32); isInt && n >= 0 {
			// #nosec G115 -- non-negative int32 checked directly above
			return uint32(n)
		}
	}
	if ordinal < 0 {
		return 0
	}
	// #nosec G115 -- ordinal indexes in-memory attachment slice
	return uint32(ordinal)
}

// MessageCreator resolves the creator address of msgID from PrCreatorName,
// falling back to stored sender identity properties.
func (s *Store) MessageCreator(msgID int64) (string, error) {
	props, err := s.GetMessageProperties(msgID,
		mapi.PrCreatorName,
		mapi.PrSenderSmtpAddress,
		mapi.PrSenderEmailAddress,
		mapi.PrSentRepresentingSmtpAddress,
		mapi.PrSentRepresentingEmailAddress,
	)
	if err != nil {
		return "", err
	}
	return senderIdentity(props), nil
}

// MessagePostMeta returns the MS-OXOPOST class, creator, and threading metadata
// stored on msgID.
func (s *Store) MessagePostMeta(msgID int64) (PostThreadInfo, error) {
	props, err := s.GetMessageProperties(msgID,
		mapi.PrMessageClass,
		mapi.PrCreatorName,
		mapi.PrSenderSmtpAddress,
		mapi.PrSenderEmailAddress,
		mapi.PrSentRepresentingSmtpAddress,
		mapi.PrSentRepresentingEmailAddress,
		mapi.PrConversationTopic,
		mapi.PrConversationIndex,
		mapi.PrInternetMessageID,
		mapi.PrInternetReferences,
	)
	if err != nil {
		return PostThreadInfo{}, err
	}
	out := PostThreadInfo{
		Creator:       senderIdentity(props),
		ConvTopic:     propStrOrEmpty(props, mapi.PrConversationTopic),
		InternetMsgID: propStrOrEmpty(props, mapi.PrInternetMessageID),
		References:    propStrOrEmpty(props, mapi.PrInternetReferences),
		MessageClass:  propStrOrEmpty(props, mapi.PrMessageClass),
	}
	if out.MessageClass == "" {
		out.MessageClass = "IPM.Note"
	}
	if v, ok := props.Get(mapi.PrConversationIndex); ok {
		if b, isBytes := v.([]byte); isBytes {
			out.ConvIndex = b
		}
	}
	return out, nil
}

func propStrOrEmpty(props mapi.PropertyValues, tag mapi.PropTag) string {
	s, ok := stringProp(props, tag)
	if !ok {
		return ""
	}
	return s
}

// CanEditMessage evaluates MS-OXCPERM EditAny vs EditOwned against creator and
// caller addresses.
func CanEditMessage(rights uint32, creator, caller string) bool {
	if rights&mapi.FrightsEditAny != 0 {
		return true
	}
	return rights&mapi.FrightsEditOwned != 0 && sameCreator(creator, caller)
}

// CanDeleteMessage evaluates MS-OXCPERM DeleteAny vs DeleteOwned against
// creator and caller addresses.
func CanDeleteMessage(rights uint32, creator, caller string) bool {
	if rights&mapi.FrightsDeleteAny != 0 {
		return true
	}
	return rights&mapi.FrightsDeleteOwned != 0 && sameCreator(creator, caller)
}

func sameCreator(creator, caller string) bool {
	c1 := normalizeIdentity(creator)
	c2 := normalizeIdentity(caller)
	return c1 != "" && c1 == c2
}

// HasOtherOwner reports whether perms contains at least one FrightsOwner entry
// other than excludeMemberID.
func HasOtherOwner(perms []PermissionEntry, excludeMemberID int64) bool {
	for _, p := range perms {
		if p.MemberID != excludeMemberID && p.Rights&mapi.FrightsOwner != 0 {
			return true
		}
	}
	return false
}

// CopyPermissions duplicates every permission entry stored on srcFolderID onto
// dstFolderID, used for subfolder ACL inheritance.
func (s *Store) CopyPermissions(srcFolderID, dstFolderID int64) error {
	perms, err := s.ListPermissions(srcFolderID)
	if err != nil {
		return err
	}
	changes := make([]PermissionChange, 0, len(perms))
	for _, p := range perms {
		if p.MemberID == mapi.MemberIDDefault || p.MemberID == mapi.MemberIDAnonymous {
			changes = append(changes, PermissionChange{Op: PermAdd, MemberID: p.MemberID, Rights: p.Rights})
			continue
		}
		changes = append(changes, PermissionChange{Op: PermAdd, Username: p.Name, Rights: p.Rights})
	}
	return s.ModifyPermissions(dstFolderID, true, changes)
}

// CopyMessage copies a message from src folder to dst folder while preserving
// its internal date, flags, categories, and MS-OXOPOST metadata.
func (s *Store) CopyMessage(src int64, uid uint32, dst int64) (MessageInfo, error) {
	return s.copyMessageWithEvent(src, uid, dst, true)
}

func (s *Store) copyMessageWithEvent(src int64, uid uint32, dst int64, emitEvent bool) (MessageInfo, error) {
	if ro, roErr := s.IsRSSFolder(dst); roErr != nil {
		return MessageInfo{}, roErr
	} else if ro {
		return MessageInfo{}, ErrReadOnlyFolder
	}
	m, err := s.MessageByUID(src, uid)
	if err != nil {
		return MessageInfo{}, err
	}
	raw, err := s.GetMessageRaw(src, uid)
	if err != nil {
		return MessageInfo{}, err
	}
	info, err := s.appendCopiedItem(dst, m, raw)
	if err != nil {
		return MessageInfo{}, err
	}
	if cats, catErr := s.GetCategories(m.ID); catErr == nil && len(cats) > 0 {
		if setErr := s.SetCategories(info.ID, cats); setErr != nil {
			s.logStoreError("copy.setcategories", setErr)
		}
	}
	if emitEvent {
		s.recordEWSEvent(EWSEvent{EventType: EWSEventCopied, FolderID: dst, ItemID: info.ID, OldFolderID: src, OldItemID: m.ID})
	}
	return info, nil
}

func (s *Store) appendCopiedItem(dst int64, m MessageInfo, raw []byte) (MessageInfo, error) {
	srcEmailID := s.EffectiveEmailID(m)
	postMeta, metaErr := s.MessagePostMeta(m.ID)
	if metaErr == nil && strings.HasPrefix(postMeta.MessageClass, "IPM.Post") {
		pm := PostMeta{
			CreatorEmail: postMeta.Creator,
			ConvTopic:    postMeta.ConvTopic,
			ConvIndex:    postMeta.ConvIndex,
			MessageClass: postMeta.MessageClass,
		}
		return s.appendWithOverlayEmailID(dst, raw, m.InternalDate, m.Flags, func(msg *oxcmail.Message) {
			applyPostMeta(msg, raw, m.InternalDate, pm)
		}, true, srcEmailID)
	}
	return s.appendWithOverlayEmailID(dst, raw, m.InternalDate, m.Flags, nil, false, srcEmailID)
}
