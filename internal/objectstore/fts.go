package objectstore

import (
	"context"
	"database/sql"
	"errors"

	"hermex/internal/oxcmail"
)

const ftsIndexVersion = 1

// SearchIndexStats reports the FTS5 search index state of a mailbox.
type SearchIndexStats struct {
	TotalMessages   int
	IndexedMessages int
	PendingMessages int
	IndexVersion    int
}

func upsertFTSTx(tx *sql.Tx, messageID int64, doc ftsDoc) error {
	if _, err := tx.Exec(`DELETE FROM message_fts WHERE rowid=?`, messageID); err != nil {
		return err
	}
	if _, err := tx.Exec(
		`INSERT INTO message_fts(rowid, subject, sender, rcpt_to, rcpt_cc, rcpt_bcc, body, categories, att_names, att_text)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		messageID, doc.Subject, doc.Sender, doc.RcptTo, doc.RcptCc, doc.RcptBcc, doc.Body, doc.Categories, doc.AttNames, doc.AttText); err != nil {
		return err
	}
	_, err := tx.Exec(
		`INSERT INTO fts_meta(message_id, version) VALUES (?, ?)
		 ON CONFLICT(message_id) DO UPDATE SET version=excluded.version`,
		messageID, ftsIndexVersion)
	return err
}

func deleteFTSTx(tx *sql.Tx, messageID int64) error {
	if _, err := tx.Exec(`DELETE FROM message_fts WHERE rowid=?`, messageID); err != nil {
		return err
	}
	_, err := tx.Exec(`DELETE FROM fts_meta WHERE message_id=?`, messageID)
	return err
}

func deleteFTS(db *sql.DB, messageID int64) error {
	if _, err := db.Exec(`DELETE FROM message_fts WHERE rowid=?`, messageID); err != nil {
		return err
	}
	_, err := db.Exec(`DELETE FROM fts_meta WHERE message_id=?`, messageID)
	return err
}

func (s *Store) indexMessageFTS(tx *sql.Tx, messageID int64, msg *oxcmail.Message) error {
	cats, err := s.GetCategories(messageID)
	if err != nil {
		cats = nil
	}
	return upsertFTSTx(tx, messageID, buildFTSDoc(msg, cats))
}

func (s *Store) syncSearchRow(messageID int64) {
	if !s.isLiveIndexedMessage(messageID) {
		if err := deleteFTS(s.idxdb, messageID); err != nil {
			s.logStoreError("fts.delete", err)
		}
		return
	}
	msg, err := s.OpenMessage(messageID)
	if err != nil {
		s.logStoreError("fts.open", err)
		return
	}
	cats, err := s.GetCategories(messageID)
	if err != nil {
		s.logStoreError("fts.categories", err)
	}
	if err := s.upsertSearchDoc(messageID, msg, cats); err != nil {
		s.logStoreError("fts.sync", err)
	}
}

func (s *Store) isLiveIndexedMessage(messageID int64) bool {
	var isDeleted int
	if err := s.objdb.QueryRow(`SELECT is_deleted FROM messages WHERE message_id=?`, messageID).Scan(&isDeleted); err != nil {
		return false
	}
	return isDeleted == 0 && s.indexedMessage(messageID)
}

func (s *Store) upsertSearchDoc(messageID int64, msg *oxcmail.Message, cats []string) (err error) {
	tx, err := s.idxdb.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	if err := upsertFTSTx(tx, messageID, buildFTSDoc(msg, cats)); err != nil {
		return err
	}
	if _, err := tx.Exec(
		`UPDATE messages SET subject=?, sender=?, rcpt=?, preview=?, has_attach=? WHERE message_id=?`,
		projectSubject(msg.Props), projectSender(msg.Props), projectRcpt(msg.Recipients),
		projectPreview(msg.Props), boolToInt(projectHasAttachments(msg)), messageID); err != nil {
		return err
	}
	return tx.Commit()
}

// SearchIndexStats returns the number of indexed and pending messages for FTS5.
func (s *Store) SearchIndexStats() (SearchIndexStats, error) {
	stats := SearchIndexStats{IndexVersion: ftsIndexVersion}
	if err := s.idxdb.QueryRow(`SELECT COUNT(*) FROM messages`).Scan(&stats.TotalMessages); err != nil {
		return stats, err
	}
	if err := s.idxdb.QueryRow(
		`SELECT COUNT(*) FROM messages m JOIN fts_meta f ON f.message_id = m.message_id WHERE f.version >= ?`,
		ftsIndexVersion).Scan(&stats.IndexedMessages); err != nil {
		return stats, err
	}
	stats.PendingMessages = max(0, stats.TotalMessages-stats.IndexedMessages)
	return stats, nil
}

// EnsureSearchIndex checks if any indexed message lacks a current FTS5 entry
// and backfills missing rows when needed.
func (s *Store) EnsureSearchIndex(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var missing int
	err := s.idxdb.QueryRow(
		`SELECT 1 FROM messages m LEFT JOIN fts_meta f ON f.message_id = m.message_id
		 WHERE f.message_id IS NULL OR f.version < ? LIMIT 1`,
		ftsIndexVersion).Scan(&missing)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = s.BackfillSearchIndex(ctx)
	return err
}

// BackfillSearchIndex populates FTS5 rows for any indexed messages missing or outdated.
func (s *Store) BackfillSearchIndex(ctx context.Context) (int, error) {
	ids, err := s.pendingFTSIDs(ctx)
	if err != nil {
		return 0, err
	}
	return s.indexFTSIDs(ctx, ids)
}

// RebuildSearchIndex clears and rebuilds the FTS5 full-text index for all live messages.
func (s *Store) RebuildSearchIndex(ctx context.Context) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := s.clearFTSIndex(); err != nil {
		return 0, err
	}
	ids, err := s.allIndexedMessageIDs(ctx)
	if err != nil {
		return 0, err
	}
	return s.indexFTSIDs(ctx, ids)
}

func (s *Store) clearFTSIndex() (err error) {
	tx, err := s.idxdb.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	if _, err := tx.Exec(`DELETE FROM message_fts`); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM fts_meta`); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) pendingFTSIDs(ctx context.Context) (_ []int64, err error) {
	rows, err := s.idxdb.QueryContext(ctx,
		`SELECT m.message_id FROM messages m LEFT JOIN fts_meta f ON f.message_id = m.message_id
		 WHERE f.message_id IS NULL OR f.version < ? ORDER BY m.message_id`,
		ftsIndexVersion)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	return scanIDList(rows)
}

func (s *Store) allIndexedMessageIDs(ctx context.Context) (_ []int64, err error) {
	rows, err := s.idxdb.QueryContext(ctx, `SELECT message_id FROM messages ORDER BY message_id`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	return scanIDList(rows)
}

func scanIDList(rows *sql.Rows) ([]int64, error) {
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

func (s *Store) indexFTSIDs(ctx context.Context, ids []int64) (int, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	updated := 0
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return updated, err
		}
		ok, err := s.backfillOneFTSRow(id)
		if err != nil {
			return updated, err
		}
		if ok {
			updated++
		}
	}
	return updated, nil
}

func (s *Store) backfillOneFTSRow(id int64) (bool, error) {
	msg, err := s.OpenMessage(id)
	if err != nil {
		s.logStoreError("fts.backfill.open", err)
		return false, nil
	}
	cats, err := s.GetCategories(id)
	if err != nil {
		s.logStoreError("fts.backfill.categories", err)
	}
	tx, err := s.idxdb.Begin()
	if err != nil {
		return false, err
	}
	defer rollbackTx(tx, &err)
	if err := upsertFTSTx(tx, id, buildFTSDoc(msg, cats)); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}
