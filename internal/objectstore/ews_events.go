package objectstore

import (
	"database/sql"
	"time"

	"hermex/internal/mapi"
)

// EWS subscription event types persisted in objects.sqlite3 ews_events.
const (
	EWSEventCreated         = "CreatedEvent"
	EWSEventModified        = "ModifiedEvent"
	EWSEventDeleted         = "DeletedEvent"
	EWSEventMoved           = "MovedEvent"
	EWSEventCopied          = "CopiedEvent"
	EWSEventNewMail         = "NewMailEvent"
	EWSEventFreeBusyChanged = "FreeBusyChangedEvent"
)

const ewsEventRetainLimit = 10000

// EWSEvent describes a single store mutation recorded for EWS Pull/Push/Streaming
// notification consumers and watermark validation.
type EWSEvent struct {
	Seq         int64
	EventType   string
	FolderID    int64
	ItemID      int64
	OldFolderID int64
	OldItemID   int64
	IsFolder    bool
	OccurredAt  time.Time
}

func execTx(tx *sql.Tx, query string, args ...any) error {
	res, err := tx.Exec(query, args...)
	if err != nil {
		return err
	}
	if err := checkRowsResult(res); err != nil {
		return err
	}
	return nil
}

func checkRowsResult(res sql.Result) error {
	if res == nil {
		return nil
	}
	rows, err := res.RowsAffected()
	if err == nil && rows < 0 {
		return sql.ErrNoRows
	}
	return nil
}

func insertEWSEventTx(tx *sql.Tx, ev EWSEvent) error {
	now := ev.OccurredAt
	if now.IsZero() {
		now = time.Now()
	}
	seq, err := insertOneEWSEventTx(tx, ev, now.Unix())
	if err != nil {
		return err
	}
	if shouldEmitFreeBusyChanged(ev) {
		fb := EWSEvent{
			EventType: EWSEventFreeBusyChanged,
			FolderID:  int64(mapi.PrivateFIDCalendar),
			ItemID:    ev.ItemID,
		}
		seq2, err2 := insertOneEWSEventTx(tx, fb, now.Unix())
		if err2 != nil {
			return err2
		}
		seq = seq2
	}
	if seq%200 == 0 && seq > ewsEventRetainLimit {
		return execTx(tx, `DELETE FROM ews_events WHERE seq <= ?`, seq-ewsEventRetainLimit)
	}
	return nil
}

func shouldEmitFreeBusyChanged(ev EWSEvent) bool {
	if ev.IsFolder || ev.EventType == EWSEventFreeBusyChanged {
		return false
	}
	cal := int64(mapi.PrivateFIDCalendar)
	return ev.FolderID == cal || ev.OldFolderID == cal
}

func insertOneEWSEventTx(tx *sql.Tx, ev EWSEvent, unixSec int64) (int64, error) {
	isFld := 0
	if ev.IsFolder {
		isFld = 1
	}
	res, err := tx.Exec(
		`INSERT INTO ews_events (event_type, folder_id, item_id, old_folder_id, old_item_id, is_folder, occurred_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		ev.EventType, ev.FolderID, ev.ItemID, ev.OldFolderID, ev.OldItemID, isFld, unixSec)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) recordEWSEvent(ev EWSEvent) {
	tx, err := s.objdb.Begin()
	if err != nil {
		s.logStoreError("ews-event.begin", err)
		return
	}
	if err := insertEWSEventTx(tx, ev); err != nil {
		if rbErr := tx.Rollback(); rbErr != nil {
			s.logStoreError("ews-event.rollback", rbErr)
		}
		s.logStoreError("ews-event.insert", err)
		return
	}
	if err := tx.Commit(); err != nil {
		s.logStoreError("ews-event.commit", err)
	}
}

// LatestEWSEventSeq returns the newest event sequence number, or 0 when empty.
func (s *Store) LatestEWSEventSeq() (int64, error) {
	var seq int64
	if err := s.objdb.QueryRow(`SELECT COALESCE(MAX(seq), 0) FROM ews_events`).Scan(&seq); err != nil {
		return 0, err
	}
	return seq, nil
}

// ValidateEWSEventSeq reports whether seq is a currently valid subscription watermark.
func (s *Store) ValidateEWSEventSeq(seq int64) (bool, error) {
	if seq < 0 {
		return false, nil
	}
	var cnt int64
	var minSeq, maxSeq sql.NullInt64
	if err := s.objdb.QueryRow(`SELECT COUNT(*), MIN(seq), MAX(seq) FROM ews_events`).Scan(&cnt, &minSeq, &maxSeq); err != nil {
		return false, err
	}
	if !maxSeq.Valid {
		return seq == 0, nil
	}
	if seq > maxSeq.Int64 {
		return false, nil
	}
	if cnt > 0 && seq < minSeq.Int64-1 {
		return false, nil
	}
	return true, nil
}

// ListEWSEventsSince returns up to limit events whose seq exceeds afterSeq, along
// with the sequence watermark of the latest event in the table.
func (s *Store) ListEWSEventsSince(afterSeq int64, limit int) (events []EWSEvent, latestSeq int64, err error) {
	latestSeq, err = s.LatestEWSEventSeq()
	if err != nil {
		return nil, 0, err
	}
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.objdb.Query(
		`SELECT seq, event_type, folder_id, item_id, old_folder_id, old_item_id, is_folder, occurred_at
		 FROM ews_events WHERE seq > ? ORDER BY seq ASC LIMIT ?`,
		afterSeq, limit)
	if err != nil {
		return nil, 0, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var ev EWSEvent
		var isFld int
		var unixSec int64
		if err := rows.Scan(&ev.Seq, &ev.EventType, &ev.FolderID, &ev.ItemID, &ev.OldFolderID, &ev.OldItemID, &isFld, &unixSec); err != nil {
			return nil, 0, err
		}
		ev.IsFolder = isFld != 0
		ev.OccurredAt = time.Unix(unixSec, 0).UTC()
		events = append(events, ev)
	}
	return events, latestSeq, rows.Err()
}
