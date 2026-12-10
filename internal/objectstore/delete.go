package objectstore

import (
	"database/sql"
	"errors"
)

// DeleteMessage permanently removes a message from a folder by its IMAP UID:
// the object (foreign-key cascade drops its property bags, recipients,
// attachments, and time-index row), the index row and mapping, and the cached
// eml. Content files are left in place, they are content-addressed and may be
// shared with other messages, so reclaiming them is a separate sweep. It
// reports ErrNotFound when no such message exists.
func (s *Store) DeleteMessage(folderID int64, uid uint32) error {
	return s.deleteMessageWithEvent(folderID, uid, true)
}

func (s *Store) deleteMessageWithEvent(folderID int64, uid uint32, emitEvent bool) error {
	var messageID int64
	var mid string
	err := s.idxdb.QueryRow(
		`SELECT message_id, mid_string FROM messages WHERE folder_id=? AND uid=?`,
		folderID, int64(uid)).Scan(&messageID, &mid)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}

	if err := s.deleteMessageRow(messageID, emitEvent); err != nil {
		return err
	}
	if _, err := s.idxdb.Exec(`DELETE FROM messages WHERE message_id=?`, messageID); err != nil {
		return err
	}
	if _, err := s.idxdb.Exec(`DELETE FROM mapping WHERE message_id=?`, messageID); err != nil {
		return err
	}
	if err := deleteFTS(s.idxdb, messageID); err != nil {
		return err
	}
	// The cached eml is a regenerable cache; removeEML logs a real IO failure
	// rather than orphaning the file silently, and treats absence as normal.
	s.removeEML(mid)
	// A hard delete bumps no change number, so the event carries the mid; the
	// consumer's diff observes the vanished row regardless.
	s.publishChange("delete", 0, mid)
	return nil
}

// DeleteObject removes a message from the object store by its EID, regardless of
// whether it was ever placed in the IMAP index. Mail is indexed and deleted by
// IMAP UID (DeleteMessage); non-mail objects (contacts, calendar items) live
// only in the object store, so the DAV layer deletes them here. The object's
// foreign-key cascade drops its property bags, recipients, and attachments; any
// stale index row, mapping, and cached eml are cleaned up too. It reports
// ErrNotFound when no such object exists.
func (s *Store) DeleteObject(messageID int64) error {
	var mid string
	err := s.objdb.QueryRow(`SELECT mid_string FROM messages WHERE message_id=?`, messageID).Scan(&mid)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if err := s.deleteMessageRow(messageID, true); err != nil {
		return err
	}
	if _, err := s.idxdb.Exec(`DELETE FROM messages WHERE message_id=?`, messageID); err != nil {
		return err
	}
	if _, err := s.idxdb.Exec(`DELETE FROM mapping WHERE message_id=?`, messageID); err != nil {
		return err
	}
	if err := deleteFTS(s.idxdb, messageID); err != nil {
		return err
	}
	s.removeEML(mid)
	s.publishChange("delete", 0, mid)
	return nil
}

// deleteMessageRow removes a message's object row, counting the deletion in its
// folder in the same transaction.
func (s *Store) deleteMessageRow(messageID int64, emitEvent bool) (err error) {
	tx, err := s.objdb.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	var parentFID, isDeleted int64
	if emitEvent {
		if scanErr := tx.QueryRow(`SELECT parent_fid, is_deleted FROM messages WHERE message_id=?`, messageID).Scan(&parentFID, &isDeleted); scanErr != nil {
			emitEvent = false
		}
	}
	if err := countMessageDeletion(tx, messageID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM jmap_email_keywords WHERE message_id=?`, messageID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM messages WHERE message_id=?`, messageID); err != nil {
		return err
	}
	if emitEvent && isDeleted == 0 {
		if err := insertEWSEventTx(tx, EWSEvent{EventType: EWSEventDeleted, FolderID: parentFID, ItemID: messageID}); err != nil {
			return err
		}
	}
	return tx.Commit()
}
