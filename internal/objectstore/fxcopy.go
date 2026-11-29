package objectstore

import (
	"database/sql"
	"errors"
	"fmt"

	"hermex/internal/ics"
	"hermex/internal/mapi"
	"hermex/internal/oxcmail"
)

// This file holds the property-serialization primitives shared by the ICS
// download path (icsdownload.go) and the generic-copy FastTransfer source below,
// plus the generic-copy source itself. Both paths emit properties through the same
// free functions so the two encoders cannot drift in the bytes they produce: the
// ICS download inherits its wire encoding from the same code the generic copy
// uses, and vice versa.

// fxFilter applies a property filter to a bag. includeMode keeps only the listed
// tags; otherwise it drops them. An empty set keeps everything (the no-filter
// default the ICS download relies on, and CopyTo's "no exclusions" case).
func fxFilter(props mapi.PropertyValues, proptags map[mapi.PropTag]struct{}, includeMode bool) mapi.PropertyValues {
	if len(proptags) == 0 {
		return props
	}
	out := make(mapi.PropertyValues, 0, len(props))
	for _, p := range props {
		_, listed := proptags[p.Tag]
		if listed == includeMode {
			out = append(out, p)
		}
	}
	return out
}

// fxToStreamProp maps a stored property to a stream property, resolving a
// named-property id (>= namedPropBase) to the GUID/kind/name the stream carries
// inline so the receiver can remap it. A named id with no mapping is an error
// rather than a silent drop.
func fxToStreamProp(store *Store, p mapi.TaggedPropVal) (ics.StreamProp, error) {
	sp := ics.StreamProp{Tag: p.Tag, Value: p.Value}
	if propid := uint16(uint32(p.Tag) >> 16); uint64(propid) >= namedPropBase {
		name, ok, err := store.NamedPropName(propid)
		if err != nil {
			return sp, err
		}
		if !ok {
			return sp, fmt.Errorf("objectstore: unresolved named property id %#x", propid)
		}
		sp.Name = &name
	}
	return sp, nil
}

// fxWriteProp writes one already-built stream property through the producer.
func fxWriteProp(producer *ics.Producer, sp ics.StreamProp) error {
	if err := producer.WriteProp(sp); err != nil {
		return fmt.Errorf("objectstore: write %s to fast-transfer stream: %w", sp.Tag, err)
	}
	return nil
}

// fxWriteProps resolves a stored property bag to stream properties and writes them.
func fxWriteProps(producer *ics.Producer, store *Store, props mapi.PropertyValues) error {
	for _, p := range props {
		sp, err := fxToStreamProp(store, p)
		if err != nil {
			return err
		}
		if err := fxWriteProp(producer, sp); err != nil {
			return err
		}
	}
	return nil
}

// fxWritePropsBuilt writes already-built stream properties (the serialized state
// meta-tags) through the producer.
func fxWritePropsBuilt(producer *ics.Producer, props []ics.StreamProp) error {
	for _, p := range props {
		if err := fxWriteProp(producer, p); err != nil {
			return err
		}
	}
	return nil
}

// CopyContext is a generic-copy FastTransfer source ([MS-OXCFXICS] 2.2.4): a fully
// rendered stream the client drains chunk by chunk through
// RopFastTransferSourceGetBuffer. Unlike the ICS download it carries no
// synchronization framing (no INCRSYNCCHG, no change header, no state), the stream
// is a bare messageContent or propList.
//
// v1 scope: the source is a single stored message (CopyTo / CopyProperties).
// Folder and attachment sources, the messageList of CopyMessages, the
// folderContent of CopyFolder, and embedded-message recursion (the CopyTo "level"
// depth) are later slices.
type CopyContext struct {
	producer *ics.Producer
	total    uint64 // the size of the rendered stream
	served   uint64 // the bytes GetBuffer handed out so far
}

// newCopyContext wraps a fully rendered stream, recording its size as the
// transfer's total.
func newCopyContext(pr *ics.Producer) *CopyContext {
	// #nosec G115 -- buffer length is a non-negative integer
	return &CopyContext{producer: pr, total: uint64(pr.PendingLen())}
}

// GetBuffer serves up to maxLen bytes of the rendered copy stream; last reports the
// stream is fully drained. Its signature matches the ICS download context so both
// satisfy the dispatch layer's FastTransfer source.
func (c *CopyContext) GetBuffer(maxLen int) (chunk []byte, last bool, err error) {
	chunk, drained := c.producer.ReadBuffer(maxLen)
	c.served += uint64(len(chunk))
	return chunk, drained, nil
}

// Progress reports the bytes served against the size of the rendered stream.
func (c *CopyContext) Progress() (done, total uint64) {
	return c.served, c.total
}

// NewCopyToMessageSource renders a stored message as a generic-copy messageContent
// ([MS-OXCFXICS] 2.2.4.1.2): its filtered property list followed by its recipient
// and attachment lists. exclude lists the property tags to omit (CopyTo's exclusion
// set); an empty set copies every property.
func (s *Store) NewCopyToMessageSource(messageID int64, exclude []mapi.PropTag) (*CopyContext, error) {
	msg, err := s.openTransferMessage(messageID)
	if err != nil {
		return nil, err
	}
	pr := &ics.Producer{}
	if err := writeCopyMessageContent(pr, s, msg, propTagSet(exclude), false); err != nil {
		return nil, err
	}
	return newCopyContext(pr), nil
}

// NewCopyPropertiesMessageSource renders a stored message's property list only,
// the CopyProperties body, with no recipients or attachments ([MS-OXCFXICS]
// 2.2.4.1.1). include is the inclusive tag set; an empty set copies nothing.
func (s *Store) NewCopyPropertiesMessageSource(messageID int64, include []mapi.PropTag) (*CopyContext, error) {
	msg, err := s.openTransferMessage(messageID)
	if err != nil {
		return nil, err
	}
	pr := &ics.Producer{}
	// An empty inclusive set selects no properties. fxFilter's empty-set rule keeps
	// everything (the exclusion default), so the empty CopyProperties case is guarded
	// here to emit nothing instead.
	if len(include) > 0 {
		if err := fxWriteProps(pr, s, fxFilter(msg.Props, propTagSet(include), true)); err != nil {
			return nil, err
		}
	}
	return newCopyContext(pr), nil
}

// NewCopyMessagesSource renders the listed messages of a folder as a generic-copy
// messageList ([MS-OXCFXICS] 2.2.4.1.3): each message framed by a StartMessage (or
// StartFAIMsg for an associated message) marker, its messageContent, and an
// EndMessage marker. The message ids are supplied by the client (the CopyMessages
// request carries them); each must be a live message of folderID. exclude is the
// property-tag exclusion set applied to every message; an empty set copies all.
func (s *Store) NewCopyMessagesSource(folderID int64, messageIDs []int64, exclude []mapi.PropTag) (*CopyContext, error) {
	pr := &ics.Producer{}
	proptags := propTagSet(exclude)
	for _, mid := range messageIDs {
		fai, err := s.messageIsAssociated(folderID, mid)
		if err != nil {
			return nil, err
		}
		msg, err := s.openTransferMessage(mid)
		if err != nil {
			return nil, err
		}
		if fai {
			pr.WriteMarker(ics.MarkerStartFAIMsg)
		} else {
			pr.WriteMarker(ics.MarkerStartMessage)
		}
		if err := writeCopyMessageContent(pr, s, msg, proptags, false); err != nil {
			return nil, err
		}
		pr.WriteMarker(ics.MarkerEndMessage)
	}
	return newCopyContext(pr), nil
}

// messageIsAssociated reports whether a live message of folderID is an associated
// (FAI) message, selecting the StartFAIMsg vs StartMessage marker for the
// messageList. A message id that is not a live row of folderID is ErrNotFound, a
// CopyMessages source emits only messages of its own folder.
func (s *Store) messageIsAssociated(folderID, messageID int64) (bool, error) {
	var assoc int
	err := s.objdb.QueryRow(
		`SELECT is_associated FROM messages WHERE message_id=? AND parent_fid=? AND is_deleted=0`,
		messageID, folderID).Scan(&assoc)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrNotFound
	}
	if err != nil {
		return false, err
	}
	return assoc != 0, nil
}

// NewCopyFolderSource renders a folder and (optionally) its subtree as a
// generic-copy topFolder ([MS-OXCFXICS] 2.2.4.1.4, the make_topfolder path):
// STARTTOPFLD, the folder's foldercontent, ENDFOLDER. subfolders selects whether
// the descendant folders are included (the CopyFolder Move/CopySubfolders flags).
//
// The topFolder path uses the no-del-props foldercontent variant: the message and
// subfolder collections follow the folder property list directly, with no
// MetaTagFXDelProp / PR_CONTAINER_HIERARCHY collection delimiters, each message's
// StartMessage/StartFAIMsg marker already carries its associated flag, so the FAI
// and normal lists need no separating tag.
//
// include, when non-nil, decides each descendant folder: one it rejects is left
// out together with its subtree, so a caller without rights on it never reads it.
func (s *Store) NewCopyFolderSource(folderID int64, subfolders bool, include func(int64) (bool, error)) (*CopyContext, error) {
	pr := &ics.Producer{}
	pr.WriteMarker(ics.MarkerStartTopFld)
	if err := s.writeFolderContentNoDelProps(pr, folderID, subfolders, include); err != nil {
		return nil, err
	}
	pr.WriteMarker(ics.MarkerEndFolder)
	return newCopyContext(pr), nil
}

// writeFolderContentNoDelProps emits a no-del-props folderContent: the folder's
// property bag, its associated (FAI) message list, its normal message list, then,
// when subfolders is set, each direct subfolder wrapped in STARTSUBFLD/ENDFOLDER,
// recursing. It mirrors the reference record_foldercontentnodelprops.
func (s *Store) writeFolderContentNoDelProps(pr *ics.Producer, folderID int64, subfolders bool, include func(int64) (bool, error)) error {
	props, err := s.GetFolderProperties(folderID)
	if err != nil {
		return err
	}
	if err := fxWriteProps(pr, s, props); err != nil {
		return err
	}
	if err := s.writeFolderMessageList(pr, folderID, true); err != nil {
		return err
	}
	if err := s.writeFolderMessageList(pr, folderID, false); err != nil {
		return err
	}
	if !subfolders {
		return nil
	}
	return s.writeSubfolders(pr, folderID, include)
}

// writeSubfolders emits each direct subfolder of folderID that include admits,
// wrapped in STARTSUBFLD/ENDFOLDER, recursing into its subtree.
func (s *Store) writeSubfolders(pr *ics.Producer, folderID int64, include func(int64) (bool, error)) error {
	subs, err := s.childFolderIDs(folderID)
	if err != nil {
		return err
	}
	for _, sub := range subs {
		if include != nil {
			ok, err := include(sub)
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
		}
		pr.WriteMarker(ics.MarkerStartSubFld)
		if err := s.writeFolderContentNoDelProps(pr, sub, true, include); err != nil {
			return err
		}
		pr.WriteMarker(ics.MarkerEndFolder)
	}
	return nil
}

// writeFolderMessageList emits the messageList of a folder's associated or normal
// messages: each framed StartFAIMsg (associated) or StartMessage (normal) +
// messageContent + EndMessage. A folder copy carries every property (no exclusion).
func (s *Store) writeFolderMessageList(pr *ics.Producer, folderID int64, associated bool) error {
	mids, err := s.folderMessageIDs(folderID, associated)
	if err != nil {
		return err
	}
	marker := ics.MarkerStartMessage
	if associated {
		marker = ics.MarkerStartFAIMsg
	}
	for _, mid := range mids {
		msg, err := s.openTransferMessage(mid)
		if err != nil {
			return err
		}
		pr.WriteMarker(marker)
		if err := writeCopyMessageContent(pr, s, msg, nil, false); err != nil {
			return err
		}
		pr.WriteMarker(ics.MarkerEndMessage)
	}
	return nil
}

// folderMessageIDs returns the ids of a folder's live messages of the requested
// associated class (FAI when associated, normal otherwise), ordered by id.
func (s *Store) folderMessageIDs(folderID int64, associated bool) (_ []int64, err error) {
	assoc := 0
	if associated {
		assoc = 1
	}
	rows, err := s.objdb.Query(
		`SELECT message_id FROM messages WHERE parent_fid=? AND is_deleted=0 AND is_associated=? ORDER BY message_id`,
		folderID, assoc)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// writeCopyMessageContent emits a generic-copy messageContent: the filtered property
// list, then the recipient list, then the attachment list. Each sub-object list is
// prefixed by a MetaTagFXDelProp for its collection so the destination starts from
// an empty collection and replaces rather than merges ([MS-OXCFXICS] 2.2.4.1.2). It
// mirrors the ICS message-change body (writeMessageChange) minus the change header
// and the INCRSYNCMESSAGE marker, generic-copy messageContent begins directly with
// the property list.
func writeCopyMessageContent(pr *ics.Producer, store *Store, msg *oxcmail.Message, proptags map[mapi.PropTag]struct{}, includeMode bool) error {
	if err := fxWriteProps(pr, store, fxFilter(msg.Props, proptags, includeMode)); err != nil {
		return err
	}
	if err := fxWriteProp(pr, ics.StreamProp{Tag: mapi.PropTag(ics.MetaTagFXDelProp), Value: int32(mapi.PrMessageRecipients)}); err != nil {
		return err
	}
	for _, r := range msg.Recipients {
		pr.WriteMarker(ics.MarkerStartRecip)
		if err := fxWriteProps(pr, store, fxFilter(r, proptags, includeMode)); err != nil {
			return err
		}
		pr.WriteMarker(ics.MarkerEndToRecip)
	}
	if err := fxWriteProp(pr, ics.StreamProp{Tag: mapi.PropTag(ics.MetaTagFXDelProp), Value: int32(mapi.PrMessageAttachments)}); err != nil {
		return err
	}
	for _, a := range msg.Attachments {
		pr.WriteMarker(ics.MarkerNewAttach)
		if err := fxWriteProps(pr, store, fxFilter(a.Props, proptags, includeMode)); err != nil {
			return err
		}
		pr.WriteMarker(ics.MarkerEndAttach)
	}
	return nil
}

// propTagSet builds a lookup set from a property-tag list; nil for an empty list.
func propTagSet(tags []mapi.PropTag) map[mapi.PropTag]struct{} {
	if len(tags) == 0 {
		return nil
	}
	m := make(map[mapi.PropTag]struct{}, len(tags))
	for _, t := range tags {
		m[t] = struct{}{}
	}
	return m
}
