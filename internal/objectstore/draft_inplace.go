package objectstore

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/oxcmail"
)

// UpdateDraftMessageInPlace updates an existing draft message in folderID while
// preserving its IMAP UID and object-store message_id. It replaces the message's
// property bag, recipients, and attachments, advances the MAPI change_number and
// IMAP modseq, rewrites the cached wire form in eml/, and refreshes the FTS row.
// ActiveSync 16.0/16.1 Sync Change commands on Drafts require a stable ServerId
// (folderID:uid) across edits.
func (s *Store) UpdateDraftMessageInPlace(folderID int64, uid uint32, msg *oxcmail.Message, flags int64) (MessageInfo, error) {
	if msg == nil {
		return MessageInfo{}, errors.New("objectstore: nil draft message")
	}
	if err := s.checkMessageTarget(folderID, isAssociated(msg.Props) == 1); err != nil {
		return MessageInfo{}, err
	}
	messageID, received, err := s.lookupDraftIndex(folderID, uid)
	if err != nil {
		return MessageInfo{}, err
	}
	prepareDraftMessageProps(msg, received, flags)

	cn, err := s.replaceObjectMessageTx(folderID, messageID, msg)
	if err != nil {
		return MessageInfo{}, err
	}

	// #nosec G115 -- a store id crosses SQLite's signed 64-bit column cleanly
	mid := midString(uint64(messageID))
	eml, err := oxcmail.Export(msg, s.mailImportOptions(received))
	if err != nil {
		return MessageInfo{}, fmt.Errorf("objectstore: export draft: %w", err)
	}
	if err := s.writeEML(mid, eml); err != nil {
		return MessageInfo{}, err
	}
	if err := s.updateDraftIndexTx(folderID, uid, messageID, msg, int64(len(eml)), flags); err != nil {
		return MessageInfo{}, err
	}
	s.publishChange("modify", cn, mid)
	return s.MessageByUID(folderID, uid)
}

func (s *Store) lookupDraftIndex(folderID int64, uid uint32) (int64, time.Time, error) {
	var msgID, recv int64
	err := s.idxdb.QueryRow(
		`SELECT message_id, received FROM messages WHERE folder_id=? AND uid=?`,
		folderID, int64(uid),
	).Scan(&msgID, &recv)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, time.Time{}, ErrNotFound
	}
	if err != nil {
		return 0, time.Time{}, err
	}
	return msgID, time.Unix(recv, 0).UTC(), nil
}

func prepareDraftMessageProps(msg *oxcmail.Message, received time.Time, flags int64) {
	if !msg.Props.Has(mapi.PrMessageDeliveryTime) {
		msg.Props.Set(mapi.PrMessageDeliveryTime, mapi.UnixToNTTime(received))
	}
	bits := appendMsgFlags(flags) | mapi.MsgFlagUnsent
	addMessageFlags(&msg.Props, bits)
}

func (s *Store) replaceObjectMessageTx(folderID, messageID int64, msg *oxcmail.Message) (cn uint64, err error) {
	tx, err := s.objdb.Begin()
	if err != nil {
		return 0, err
	}
	defer rollbackTx(tx, &err)

	if err := requireMessageTx(tx, messageID); err != nil {
		return 0, err
	}
	if err := s.clearMessageChildrenTx(tx, messageID); err != nil {
		return 0, err
	}
	if err := s.insertMessageProps(tx, messageID, msg.Props); err != nil {
		return 0, err
	}
	if err := s.insertMessageChildren(tx, messageID, msg); err != nil {
		return 0, err
	}
	cn, err = allocateCN(tx)
	if err != nil {
		return 0, err
	}
	if err := updateMessageHeaderRowTx(tx, folderID, messageID, cn, msg); err != nil {
		return 0, err
	}
	if err := recordModifiedEWSEventTx(tx, messageID); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return cn, nil
}

func (s *Store) clearMessageChildrenTx(tx *sql.Tx, messageID int64) error {
	for _, q := range []string{
		`DELETE FROM message_properties WHERE message_id=?`,
		`DELETE FROM recipients WHERE message_id=?`,
		`DELETE FROM attachments WHERE message_id=?`,
		`DELETE FROM msgtime_index WHERE message_id=?`,
	} {
		if err := execTx(tx, q, messageID); err != nil {
			return err
		}
	}
	return nil
}

func updateMessageHeaderRowTx(tx *sql.Tx, folderID, messageID int64, cn uint64, msg *oxcmail.Message) error {
	// #nosec G115 -- a store id crosses SQLite's signed 64-bit column cleanly
	if err := execTx(tx,
		`UPDATE messages
		    SET change_number=?, read_state=?, message_size=?, is_associated=?
		  WHERE message_id=?`,
		int64(cn), readState(msg.Props), messageSize(msg), isAssociated(msg.Props), messageID); err != nil {
		return err
	}
	return insertMsgTime(tx, folderID, messageID, msg.Props)
}

func (s *Store) updateDraftIndexTx(folderID int64, uid uint32, messageID int64, msg *oxcmail.Message, wireSize, flags int64) (err error) {
	cats, catErr := s.GetCategories(messageID)
	if catErr != nil {
		cats = nil
	}
	tx, err := s.idxdb.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)

	modseq, err := nextModSeq(tx, folderID)
	if err != nil {
		return err
	}
	if err := updateDraftIndexRowTx(tx, folderID, uid, messageID, msg, wireSize, flags, modseq); err != nil {
		return err
	}
	if err := upsertFTSTx(tx, messageID, buildFTSDoc(msg, cats)); err != nil {
		return err
	}
	return tx.Commit()
}

func updateDraftIndexRowTx(tx *sql.Tx, folderID int64, uid uint32, messageID int64, msg *oxcmail.Message, wireSize, flags, modseq int64) error {
	_, err := tx.Exec(
		`UPDATE messages
		    SET mod_time=?, unsent=?, read=?, flagged=?, replied=?, deleted=?,
		        subject=?, sender=?, rcpt=?, size=?, modseq=?, preview=?, has_attach=?
		  WHERE message_id=? AND folder_id=? AND uid=?`,
		time.Now().Unix(),
		boolToInt(flags&FlagDraft != 0),
		boolToInt(flags&FlagSeen != 0),
		boolToInt(flags&FlagFlagged != 0),
		boolToInt(flags&FlagAnswered != 0),
		boolToInt(flags&FlagDeleted != 0),
		projectSubject(msg.Props),
		projectSender(msg.Props),
		projectRcpt(msg.Recipients),
		wireSize,
		modseq,
		projectPreview(msg.Props),
		boolToInt(projectHasAttachments(msg)),
		messageID, folderID, int64(uid),
	)
	return err
}
