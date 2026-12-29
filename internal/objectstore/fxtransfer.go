package objectstore

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/oxcmail"
)

// UploadAction selects UploadItems behavior ([MS-OXWSBTRF] CreateActionType).
type UploadAction string

const (
	UploadCreateNew      UploadAction = "CreateNew"
	UploadUpdate         UploadAction = "Update"
	UploadUpdateOrCreate UploadAction = "UpdateOrCreate"
)

// ExportMessageFX serializes a single message and its properties, recipients, and
// attachments as a FastTransfer stream ([MS-OXWSBTRF] / [MS-OXCFXICS]).
func (s *Store) ExportMessageFX(messageID int64) ([]byte, error) {
	src, err := s.NewCopyToMessageSource(messageID, nil)
	if err != nil {
		return nil, err
	}
	var out []byte
	for {
		chunk, last, err := src.GetBuffer(64 * 1024)
		if err != nil {
			return nil, err
		}
		out = append(out, chunk...)
		if last {
			break
		}
	}
	return out, nil
}

// UploadMessageFX imports a FastTransfer message stream created by ExportMessageFX
// into folderID under CreateNew, Update, or UpdateOrCreate semantics, ensuring mail
// items enter the IMAP/search index cleanly.
func (s *Store) UploadMessageFX(folderID, existingID int64, action UploadAction, isAssociated bool, data []byte) (MessageInfo, error) {
	msg, err := s.collectUploadedFXMessage(folderID, isAssociated, data)
	if err != nil {
		return MessageInfo{}, err
	}
	switch action {
	case UploadCreateNew:
		return s.storeNewUploadedFX(folderID, msg, isAssociated)
	case UploadUpdate:
		return s.replaceUploadedFX(folderID, existingID, msg, isAssociated)
	case UploadUpdateOrCreate:
		parentFID, exists, err := s.messageParentFolder(existingID)
		if err != nil {
			return MessageInfo{}, err
		}
		if exists && parentFID == folderID {
			return s.replaceUploadedFX(folderID, existingID, msg, isAssociated)
		}
		return s.storeNewUploadedFX(folderID, msg, isAssociated)
	default:
		return MessageInfo{}, fmt.Errorf("objectstore: unsupported UploadAction %q", action)
	}
}

func (s *Store) collectUploadedFXMessage(folderID int64, isAssociated bool, data []byte) (*oxcmail.Message, error) {
	um := &UploadMessage{
		store:      s,
		folderID:   folderID,
		associated: isAssociated,
		msg:        &oxcmail.Message{},
	}
	col := NewMessageCollector(um)
	if err := col.PutBuffer(data); err != nil {
		return nil, err
	}
	return um.msg, nil
}

func (s *Store) messageParentFolder(messageID int64) (int64, bool, error) {
	if messageID <= 0 {
		return 0, false, nil
	}
	var parent int64
	err := s.objdb.QueryRow(`SELECT parent_fid FROM messages WHERE message_id=? AND is_deleted=0`, messageID).Scan(&parent)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return parent, true, nil
}

func (s *Store) storeNewUploadedFX(folderID int64, msg *oxcmail.Message, isAssociated bool) (MessageInfo, error) {
	if isAssociated {
		msg.Props.Set(mapi.PrMessageFlags, mapiFlagAssociated(msg.Props))
		return s.createFXObjectOnly(folderID, msg, true)
	}
	if s.isMailUploadFolder(folderID) {
		return s.createAndIndexFXMessage(folderID, msg)
	}
	return s.createFXObjectOnly(folderID, msg, false)
}

func (s *Store) createFXObjectOnly(folderID int64, msg *oxcmail.Message, isAssociated bool) (MessageInfo, error) {
	if isAssociated {
		eid, err := s.createAssociatedMessage(folderID, msg)
		if err != nil {
			return MessageInfo{}, err
		}
		return MessageInfo{ID: eid}, nil
	}
	eid, err := s.CreateMessage(folderID, msg)
	if err != nil {
		return MessageInfo{}, err
	}
	return MessageInfo{ID: eid}, nil
}

func (s *Store) createAssociatedMessage(folderID int64, msg *oxcmail.Message) (createdID int64, err error) {
	tx, err := s.objdb.Begin()
	if err != nil {
		return 0, err
	}
	defer rollbackTx(tx, &err)
	eid, err := allocateEIDFromFolder(tx, folderID)
	if err != nil {
		return 0, err
	}
	cn, err := allocateCN(tx)
	if err != nil {
		return 0, err
	}
	mid := midString(eid)
	// #nosec G115 -- store id crosses SQLite signed 64-bit column cleanly
	id := int64(eid)
	if err := execTx(tx,
		`INSERT INTO messages (message_id, parent_fid, is_associated, change_number, read_state, message_size, mid_string)
		 VALUES (?, ?, 1, ?, ?, ?, ?)`,
		// #nosec G115 -- SQLite stores monotonic change number in signed 64-bit column
		id, folderID, int64(cn), readState(msg.Props), messageSize(msg), mid); err != nil {
		return 0, err
	}
	if err := s.insertMessageProps(tx, id, msg.Props); err != nil {
		return 0, err
	}
	if err := s.insertMessageChildren(tx, id, msg); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	s.publishChange("create", cn, mid)
	return id, nil
}

func mapiFlagAssociated(p mapi.PropertyValues) int32 {
	if raw, ok := p.Get(mapi.PrMessageFlags); ok {
		if v, isInt := raw.(int32); isInt {
			return v
		}
	}
	return 0
}

func (s *Store) createAndIndexFXMessage(folderID int64, msg *oxcmail.Message) (MessageInfo, error) {
	eid, err := s.CreateMessage(folderID, msg)
	if err != nil {
		return MessageInfo{}, err
	}
	// #nosec G115 -- store id crosses SQLite signed 64-bit column cleanly
	mid := midString(uint64(eid))
	eml, err := oxcmail.Export(msg, s.ExportOptions())
	if err != nil {
		return MessageInfo{}, fmt.Errorf("objectstore: export uploaded fx: %w", err)
	}
	if err := s.writeEML(mid, eml); err != nil {
		return MessageInfo{}, err
	}
	received := propTime(msg.Props, mapi.PrMessageDeliveryTime)
	if received.IsZero() {
		received = time.Now()
	}
	var flags int64
	if rawMF, ok := msg.Props.Get(mapi.PrMessageFlags); ok {
		if mf, isInt := rawMF.(int32); isInt && mf&mapi.MsgFlagRead != 0 {
			flags |= FlagSeen
		}
	}
	uid, err := s.indexMessage(folderID, eid, mid, msg, int64(len(eml)), received, flags)
	if err != nil {
		return MessageInfo{}, err
	}
	// #nosec G115 -- IMAP UID fits uint32
	return MessageInfo{ID: eid, UID: uint32(uid), InternalDate: received.UTC(), Size: int64(len(eml)), Flags: flags}, nil
}

func (s *Store) replaceUploadedFX(folderID, existingID int64, msg *oxcmail.Message, isAssociated bool) (MessageInfo, error) {
	parentFID, exists, err := s.messageParentFolder(existingID)
	if err != nil {
		return MessageInfo{}, err
	}
	if !exists || parentFID != folderID {
		return MessageInfo{}, ErrNotFound
	}
	// #nosec G115 -- store id round-trips across uint64/int64
	um := &UploadMessage{
		store:      s,
		folderID:   folderID,
		mid:        uint64(existingID),
		associated: isAssociated,
		isNew:      false,
		msg:        msg,
	}
	committedID, err := um.Commit()
	if err != nil {
		return MessageInfo{}, err
	}
	if committedID == 0 {
		return MessageInfo{}, ErrNotFound
	}
	s.recordEWSEvent(EWSEvent{EventType: EWSEventModified, FolderID: folderID, ItemID: existingID})
	if !isAssociated && s.isMailUploadFolder(folderID) {
		info, reErr := s.ReindexMessage(existingID)
		if reErr == nil {
			return info, nil
		}
	}
	return MessageInfo{ID: existingID}, nil
}

func (s *Store) isMailUploadFolder(folderID int64) bool {
	switch folderID {
	case int64(mapi.PrivateFIDCalendar), int64(mapi.PrivateFIDContacts),
		int64(mapi.PrivateFIDQuickContacts), int64(mapi.PrivateFIDIMContactList),
		int64(mapi.PrivateFIDRecipientCache), int64(mapi.PrivateFIDTasks),
		int64(mapi.PrivateFIDNotes), int64(mapi.PrivateFIDJournal):
		return false
	}
	props, err := s.GetFolderProperties(folderID, mapi.PrContainerClass)
	if err != nil {
		return true
	}
	rawClass, ok := props.Get(mapi.PrContainerClass)
	if !ok {
		return true
	}
	class, isStr := rawClass.(string)
	if !isStr || class == "" || class == mapi.ContainerClassNote {
		return true
	}
	return false
}
