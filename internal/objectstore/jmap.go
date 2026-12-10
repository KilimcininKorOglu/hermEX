package objectstore

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// JMAPBlob holds an uploaded RFC 8620 §6.1 binary object prior to Email/import
// or download.
type JMAPBlob struct {
	BlobID    string
	MediaType string
	SizeBytes int64
	Data      []byte
	ExpiresAt int64
	CreatedAt int64
}

// JMAPSubmission holds one RFC 8621 §7 EmailSubmission record.
type JMAPSubmission struct {
	ID                 string
	IdentityID         string
	EmailID            string
	ThreadID           string
	EnvelopeFrom       string
	EnvelopeToJSON     string
	SendAt             int64
	UndoStatus         string
	DeliveryStatusJSON string
	ChangeSeq          int64
}

// SaveJMAPBlob persists an uploaded blob with an expiration unix timestamp.
func (s *Store) SaveJMAPBlob(blobID, mediaType string, data []byte, expiresAt int64) (JMAPBlob, error) {
	if blobID == "" {
		return JMAPBlob{}, errors.New("objectstore: empty blob id")
	}
	if mediaType == "" {
		mediaType = "application/octet-stream"
	}
	now := time.Now().Unix()
	size := int64(len(data))
	_, err := s.objdb.Exec(
		`INSERT OR REPLACE INTO jmap_blobs (blob_id, media_type, size_bytes, data, expires_at, created_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		blobID, mediaType, size, data, expiresAt, now,
	)
	if err != nil {
		return JMAPBlob{}, err
	}
	return JMAPBlob{
		BlobID:    blobID,
		MediaType: mediaType,
		SizeBytes: size,
		Data:      data,
		ExpiresAt: expiresAt,
		CreatedAt: now,
	}, nil
}

// GetJMAPBlob reads an active uploaded blob, returning ErrNotFound when missing or expired.
func (s *Store) GetJMAPBlob(blobID string, nowUnix int64) (JMAPBlob, error) {
	var b JMAPBlob
	err := s.objdb.QueryRow(
		`SELECT blob_id, media_type, size_bytes, data, expires_at, created_at
		   FROM jmap_blobs WHERE blob_id = ?`, blobID,
	).Scan(&b.BlobID, &b.MediaType, &b.SizeBytes, &b.Data, &b.ExpiresAt, &b.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return JMAPBlob{}, ErrNotFound
	}
	if err != nil {
		return JMAPBlob{}, err
	}
	if b.ExpiresAt > 0 && nowUnix > b.ExpiresAt {
		return JMAPBlob{}, ErrNotFound
	}
	return b, nil
}

// CopyJMAPBlob duplicates an existing blob under a new blobID.
func (s *Store) CopyJMAPBlob(srcBlobID, dstBlobID string, expiresAt int64) (JMAPBlob, error) {
	src, err := s.GetJMAPBlob(srcBlobID, 0)
	if err != nil {
		return JMAPBlob{}, err
	}
	return s.SaveJMAPBlob(dstBlobID, src.MediaType, src.Data, expiresAt)
}

// PruneExpiredJMAPBlobs deletes uploaded blobs whose expiration has passed.
func (s *Store) PruneExpiredJMAPBlobs(nowUnix int64) (int64, error) {
	res, err := s.objdb.Exec(`DELETE FROM jmap_blobs WHERE expires_at > 0 AND expires_at <= ?`, nowUnix)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// CreateJMAPSubmission stores a new EmailSubmission and advances EmailSubmission state.
func (s *Store) CreateJMAPSubmission(sub JMAPSubmission) (_ JMAPSubmission, err error) {
	if sub.ID == "" || sub.EmailID == "" {
		return JMAPSubmission{}, errors.New("objectstore: submission requires id and emailId")
	}
	tx, err := s.objdb.Begin()
	if err != nil {
		return JMAPSubmission{}, err
	}
	defer rollbackTx(tx, &err)

	seq, err := appendJMAPStateTx(tx, "EmailSubmission", sub.ID, "create")
	if err != nil {
		return JMAPSubmission{}, err
	}
	sub.ChangeSeq = seq
	if _, err := tx.Exec(
		`INSERT INTO jmap_submissions
		   (submission_id, identity_id, email_id, thread_id, envelope_from, envelope_to_json,
		    send_at, undo_status, delivery_status_json, change_seq)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sub.ID, sub.IdentityID, sub.EmailID, sub.ThreadID, sub.EnvelopeFrom,
		sub.EnvelopeToJSON, sub.SendAt, sub.UndoStatus, sub.DeliveryStatusJSON, seq,
	); err != nil {
		return JMAPSubmission{}, err
	}
	if err := tx.Commit(); err != nil {
		return JMAPSubmission{}, err
	}
	s.publishChange("jmap", uint64(max(seq, 0)), "EmailSubmission")
	return sub, nil
}

// ListJMAPSubmissions lists all stored EmailSubmission entries.
func (s *Store) ListJMAPSubmissions() (out []JMAPSubmission, err error) {
	rows, err := s.objdb.Query(
		`SELECT submission_id, identity_id, email_id, thread_id, envelope_from,
		        envelope_to_json, send_at, undo_status, delivery_status_json, change_seq
		   FROM jmap_submissions ORDER BY send_at DESC, submission_id ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		sub, scanErr := scanSubmissionRow(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, sub)
	}
	return out, rows.Err()
}

// GetJMAPSubmission fetches a single EmailSubmission by id.
func (s *Store) GetJMAPSubmission(id string) (JMAPSubmission, error) {
	row := s.objdb.QueryRow(
		`SELECT submission_id, identity_id, email_id, thread_id, envelope_from,
		        envelope_to_json, send_at, undo_status, delivery_status_json, change_seq
		   FROM jmap_submissions WHERE submission_id = ?`, id,
	)
	sub, err := scanSubmissionRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return JMAPSubmission{}, ErrNotFound
	}
	return sub, err
}

func scanSubmissionRow(s interface {
	Scan(dest ...any) error
}) (JMAPSubmission, error) {
	var sub JMAPSubmission
	if err := s.Scan(
		&sub.ID, &sub.IdentityID, &sub.EmailID, &sub.ThreadID, &sub.EnvelopeFrom,
		&sub.EnvelopeToJSON, &sub.SendAt, &sub.UndoStatus, &sub.DeliveryStatusJSON, &sub.ChangeSeq,
	); err != nil {
		return JMAPSubmission{}, err
	}
	return sub, nil
}

// UpdateJMAPSubmission updates undoStatus and deliveryStatus of an existing submission.
func (s *Store) UpdateJMAPSubmission(id, undoStatus, deliveryStatusJSON string) (err error) {
	tx, err := s.objdb.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)

	var one int
	if err := tx.QueryRow(`SELECT 1 FROM jmap_submissions WHERE submission_id = ?`, id).Scan(&one); errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	seq, err := appendJMAPStateTx(tx, "EmailSubmission", id, "update")
	if err != nil {
		return err
	}
	if _, err := tx.Exec(
		`UPDATE jmap_submissions SET undo_status = ?, delivery_status_json = ?, change_seq = ? WHERE submission_id = ?`,
		undoStatus, deliveryStatusJSON, seq, id,
	); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.publishChange("jmap", uint64(max(seq, 0)), "EmailSubmission")
	return nil
}

// DeleteJMAPSubmission removes an EmailSubmission and records a destroy entry.
func (s *Store) DeleteJMAPSubmission(id string) (err error) {
	tx, err := s.objdb.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)

	var one int
	if err := tx.QueryRow(`SELECT 1 FROM jmap_submissions WHERE submission_id = ?`, id).Scan(&one); errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	seq, err := appendJMAPStateTx(tx, "EmailSubmission", id, "destroy")
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM jmap_submissions WHERE submission_id = ?`, id); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.publishChange("jmap", uint64(max(seq, 0)), "EmailSubmission")
	return nil
}

// RecordJMAPChange appends a JMAP state log entry for entityType and wakes listeners.
func (s *Store) RecordJMAPChange(entityType, entityID, op string) (int64, error) {
	res, err := s.objdb.Exec(
		`INSERT INTO jmap_state_log (entity_type, entity_id, op) VALUES (?, ?, ?)`,
		entityType, entityID, op,
	)
	if err != nil {
		return 0, err
	}
	seq, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	s.publishChange("jmap", uint64(max(seq, 0)), entityType)
	return seq, nil
}

func appendJMAPStateTx(tx *sql.Tx, entityType, entityID, op string) (int64, error) {
	res, err := tx.Exec(
		`INSERT INTO jmap_state_log (entity_type, entity_id, op) VALUES (?, ?, ?)`,
		entityType, entityID, op,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// JMAPTypeState returns the latest monotonic sequence for one JMAP data type.
func (s *Store) JMAPTypeState(entityType string) (int64, error) {
	var seq int64
	err := s.objdb.QueryRow(
		`SELECT COALESCE(MAX(seq), 0) FROM jmap_state_log WHERE entity_type = ?`, entityType,
	).Scan(&seq)
	return seq, err
}

// JMAPChangesSince computes created/updated/destroyed IDs since sinceSeq per RFC 8620 §5.2.
func (s *Store) JMAPChangesSince(entityType string, sinceSeq int64, maxChanges int) (newState int64, created, updated, destroyed []string, more bool, err error) {
	newState, err = s.JMAPTypeState(entityType)
	if err != nil || sinceSeq >= newState {
		return newState, nil, nil, nil, false, err
	}
	createdMap, updatedMap, destroyedMap, more, err := s.scanJMAPChanges(entityType, sinceSeq, maxChanges)
	if err != nil {
		return 0, nil, nil, nil, false, err
	}
	for id := range createdMap {
		if destroyedMap[id] {
			delete(destroyedMap, id)
			continue
		}
		created = append(created, id)
	}
	for id := range updatedMap {
		if !createdMap[id] && !destroyedMap[id] {
			updated = append(updated, id)
		}
	}
	for id := range destroyedMap {
		destroyed = append(destroyed, id)
	}
	return newState, created, updated, destroyed, more, nil
}

func (s *Store) scanJMAPChanges(entityType string, sinceSeq int64, maxChanges int) (created, updated, destroyed map[string]bool, more bool, err error) {
	created = map[string]bool{}
	updated = map[string]bool{}
	destroyed = map[string]bool{}
	rows, err := s.objdb.Query(
		`SELECT entity_id, op FROM jmap_state_log WHERE entity_type = ? AND seq > ? ORDER BY seq ASC`,
		entityType, sinceSeq,
	)
	if err != nil {
		return nil, nil, nil, false, err
	}
	defer closeRows(rows, &err)
	seen := map[string]bool{}
	for rows.Next() {
		var id, op string
		if err := rows.Scan(&id, &op); err != nil {
			return nil, nil, nil, false, err
		}
		if maxChanges > 0 && !seen[id] && len(seen) >= maxChanges {
			more = true
			break
		}
		seen[id] = true
		recordChangeOp(id, op, op == "destroy", created, updated, destroyed)
	}
	return created, updated, destroyed, more, rows.Err()
}

// JMAPQuerySnapshot captures one query result list at a given queryState so
// subsequent */queryChanges calls can calculate RFC 8620 §5.6 deltas.
type JMAPQuerySnapshot struct {
	EntityType string
	QueryHash  string
	QueryState string
	IDs        []string
	Total      int
	CreatedAt  int64
}

const maxJMAPQuerySnapshotsPerStore = 256

// SaveJMAPQuerySnapshot stores or replaces a query snapshot and caps total stored
// snapshots per mailbox store to avoid unbounded growth.
func (s *Store) SaveJMAPQuerySnapshot(snap JMAPQuerySnapshot) error {
	if snap.EntityType == "" || snap.QueryHash == "" || snap.QueryState == "" {
		return errors.New("objectstore: incomplete query snapshot key")
	}
	idsJSON, err := json.Marshal(snap.IDs)
	if err != nil {
		return err
	}
	now := snap.CreatedAt
	if now == 0 {
		now = time.Now().UnixMilli()
	}
	if _, err := s.objdb.Exec(
		`INSERT OR REPLACE INTO jmap_query_snapshots
		   (entity_type, query_hash, query_state, ids_json, total, created_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		snap.EntityType, snap.QueryHash, snap.QueryState, string(idsJSON), snap.Total, now,
	); err != nil {
		return err
	}
	_, err = s.objdb.Exec(
		`DELETE FROM jmap_query_snapshots
		  WHERE rowid NOT IN (
		    SELECT rowid FROM jmap_query_snapshots ORDER BY created_at DESC LIMIT ?
		  )`, maxJMAPQuerySnapshotsPerStore,
	)
	return err
}

// GetJMAPQuerySnapshot retrieves the snapshot for (entityType, queryHash, queryState).
func (s *Store) GetJMAPQuerySnapshot(entityType, queryHash, queryState string) (JMAPQuerySnapshot, bool, error) {
	var rawIDs string
	snap := JMAPQuerySnapshot{EntityType: entityType, QueryHash: queryHash, QueryState: queryState}
	err := s.objdb.QueryRow(
		`SELECT ids_json, total, created_at
		   FROM jmap_query_snapshots
		  WHERE entity_type = ? AND query_hash = ? AND query_state = ?`,
		entityType, queryHash, queryState,
	).Scan(&rawIDs, &snap.Total, &snap.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return JMAPQuerySnapshot{}, false, nil
	}
	if err != nil {
		return JMAPQuerySnapshot{}, false, err
	}
	if err := json.Unmarshal([]byte(rawIDs), &snap.IDs); err != nil {
		return JMAPQuerySnapshot{}, false, err
	}
	return snap, true, nil
}

// GetJMAPKeywords returns persistent non-IMAP JMAP keywords (such as $mdnsent)
// attached to messageID, sorted ascending.
func (s *Store) GetJMAPKeywords(messageID int64) (out []string, err error) {
	rows, err := s.objdb.Query(
		`SELECT keyword FROM jmap_email_keywords WHERE message_id = ? ORDER BY keyword ASC`, messageID,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var kw string
		if scanErr := rows.Scan(&kw); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, kw)
	}
	return out, rows.Err()
}

// HasJMAPKeyword reports whether keyword is stored on messageID.
func (s *Store) HasJMAPKeyword(messageID int64, keyword string) (bool, error) {
	var one int
	err := s.objdb.QueryRow(
		`SELECT 1 FROM jmap_email_keywords WHERE message_id = ? AND keyword = ?`,
		messageID, strings.ToLower(strings.TrimSpace(keyword)),
	).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// SetJMAPKeywords replaces the persistent JMAP keyword set on messageID, bumps
// change numbers, and publishes the change.
func (s *Store) SetJMAPKeywords(messageID int64, keywords []string) (err error) {
	tx, err := s.objdb.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	if _, err := tx.Exec(`DELETE FROM jmap_email_keywords WHERE message_id = ?`, messageID); err != nil {
		return err
	}
	for _, kw := range keywords {
		norm := strings.ToLower(strings.TrimSpace(kw))
		if norm == "" {
			continue
		}
		if _, err := tx.Exec(`INSERT OR IGNORE INTO jmap_email_keywords (message_id, keyword) VALUES (?, ?)`, messageID, norm); err != nil {
			return err
		}
	}
	cn, err := s.bumpMessagePropsTx(tx, messageID, nil)
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.publishChange("modify", cn, "")
	return nil
}

// AddJMAPKeyword adds keyword to messageID idempotently, bumps change numbers,
// and publishes the change.
func (s *Store) AddJMAPKeyword(messageID int64, keyword string) (err error) {
	norm := strings.ToLower(strings.TrimSpace(keyword))
	if norm == "" {
		return errors.New("objectstore: empty jmap keyword")
	}
	tx, err := s.objdb.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	if _, err := tx.Exec(`INSERT OR IGNORE INTO jmap_email_keywords (message_id, keyword) VALUES (?, ?)`, messageID, norm); err != nil {
		return err
	}
	cn, err := s.bumpMessagePropsTx(tx, messageID, nil)
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.publishChange("modify", cn, "")
	return nil
}

// JMAPCalendarNotification holds one JMAP CalendarEventNotification record.
type JMAPCalendarNotification struct {
	ID               string
	CreatedAt        int64
	ChangedByName    string
	ChangedByEmail   string
	NotificationType string
	CalendarEventID  string
	IsDraft          bool
	EventJSON        string
	EventDiffJSON    string
	ChangeSeq        int64
}

// CreateJMAPCalendarNotification inserts a calendar event change notification
// and advances the CalendarEventNotification JMAP state log.
func (s *Store) CreateJMAPCalendarNotification(n JMAPCalendarNotification) (resNotif JMAPCalendarNotification, err error) {
	if n.ID == "" || n.CalendarEventID == "" {
		return JMAPCalendarNotification{}, errors.New("objectstore: notification requires id and calendarEventId")
	}
	if n.CreatedAt == 0 {
		n.CreatedAt = time.Now().Unix()
	}
	tx, err := s.objdb.Begin()
	if err != nil {
		return JMAPCalendarNotification{}, err
	}
	defer rollbackTx(tx, &err)
	seq, err := appendJMAPStateTx(tx, "CalendarEventNotification", n.ID, "create")
	if err != nil {
		return JMAPCalendarNotification{}, err
	}
	n.ChangeSeq = seq
	if _, err := tx.Exec(
		`INSERT INTO jmap_calendar_notifications
		   (id, created_at, changed_by_name, changed_by_email, notification_type,
		    calendar_event_id, is_draft, event_json, event_diff_json, change_seq)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		n.ID, n.CreatedAt, n.ChangedByName, n.ChangedByEmail, n.NotificationType,
		n.CalendarEventID, boolToInt(n.IsDraft), nonEmptyJSON(n.EventJSON), nonEmptyJSON(n.EventDiffJSON), seq,
	); err != nil {
		return JMAPCalendarNotification{}, err
	}
	if err := tx.Commit(); err != nil {
		return JMAPCalendarNotification{}, err
	}
	s.publishChange("jmap", uint64(max(seq, 0)), "CalendarEventNotification")
	return n, nil
}

func nonEmptyJSON(s string) string {
	if strings.TrimSpace(s) == "" {
		return "{}"
	}
	return s
}

// ListJMAPCalendarNotifications returns all stored calendar notifications ordered newest first.
func (s *Store) ListJMAPCalendarNotifications() (out []JMAPCalendarNotification, err error) {
	rows, err := s.objdb.Query(
		`SELECT id, created_at, changed_by_name, changed_by_email, notification_type,
		        calendar_event_id, is_draft, event_json, event_diff_json, change_seq
		   FROM jmap_calendar_notifications ORDER BY created_at DESC, id ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		item, scanErr := scanCalendarNotifRow(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// GetJMAPCalendarNotification returns a single calendar notification by id.
func (s *Store) GetJMAPCalendarNotification(id string) (JMAPCalendarNotification, error) {
	row := s.objdb.QueryRow(
		`SELECT id, created_at, changed_by_name, changed_by_email, notification_type,
		        calendar_event_id, is_draft, event_json, event_diff_json, change_seq
		   FROM jmap_calendar_notifications WHERE id = ?`, id,
	)
	item, err := scanCalendarNotifRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return JMAPCalendarNotification{}, ErrNotFound
	}
	return item, err
}

// DeleteJMAPCalendarNotification destroys a calendar notification and records the state change.
func (s *Store) DeleteJMAPCalendarNotification(id string) (err error) {
	tx, err := s.objdb.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	var one int
	if err := tx.QueryRow(`SELECT 1 FROM jmap_calendar_notifications WHERE id = ?`, id).Scan(&one); errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	seq, err := appendJMAPStateTx(tx, "CalendarEventNotification", id, "destroy")
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM jmap_calendar_notifications WHERE id = ?`, id); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.publishChange("jmap", uint64(max(seq, 0)), "CalendarEventNotification")
	return nil
}

func scanCalendarNotifRow(s interface {
	Scan(dest ...any) error
}) (JMAPCalendarNotification, error) {
	var item JMAPCalendarNotification
	var draftInt int
	if err := s.Scan(
		&item.ID, &item.CreatedAt, &item.ChangedByName, &item.ChangedByEmail, &item.NotificationType,
		&item.CalendarEventID, &draftInt, &item.EventJSON, &item.EventDiffJSON, &item.ChangeSeq,
	); err != nil {
		return JMAPCalendarNotification{}, err
	}
	item.IsDraft = draftInt != 0
	return item, nil
}
