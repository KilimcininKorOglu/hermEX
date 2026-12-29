package objectstore

import (
	"strings"
	"time"

	"hermex/internal/mapi"
)

const (
	defaultSubscriptionScan = 2000
	maxSubscriptionScan     = 10000
)

// SubscriptionMessage carries index metadata and transport headers for one
// message carrying a List-Unsubscribe header.
type SubscriptionMessage struct {
	MessageID  int64
	FolderID   int64
	UID        uint32
	Sender     string
	Subject    string
	Received   time.Time
	Read       bool
	Size       int64
	RawHeaders string
}

// SubscriptionActionRecord stores the user's unsubscribe state for one list or sender key.
type SubscriptionActionRecord struct {
	SubKey         string
	SenderEmail    string
	ListID         string
	Status         string
	Method         string
	Target         string
	UnsubscribedAt int64
	LastError      string
	UpdatedAt      int64
}

// ScanSubscriptionHeaders inspects the most recent non-deleted messages across
// folderIDs and returns only those whose PR_TRANSPORT_MESSAGE_HEADERS contains
// a List-Unsubscribe field. Message bodies are never opened.
func (s *Store) ScanSubscriptionHeaders(folderIDs []int64, maxMessages int) ([]SubscriptionMessage, error) {
	if len(folderIDs) == 0 {
		return nil, nil
	}
	limit := normalizeSubscriptionScanLimit(maxMessages)
	meta, err := s.listSubscriptionCandidates(folderIDs, limit)
	if err != nil || len(meta) == 0 {
		return nil, err
	}
	ids := make([]int64, len(meta))
	for i := range meta {
		ids[i] = meta[i].MessageID
	}
	headers, err := s.readTransportHeadersBatch(ids)
	if err != nil {
		return nil, err
	}
	return filterSubscriptionMessages(meta, headers), nil
}

func normalizeSubscriptionScanLimit(maxMessages int) int {
	if maxMessages <= 0 {
		return defaultSubscriptionScan
	}
	if maxMessages > maxSubscriptionScan {
		return maxSubscriptionScan
	}
	return maxMessages
}

func (s *Store) listSubscriptionCandidates(folderIDs []int64, limit int) (out []SubscriptionMessage, err error) {
	args := make([]any, 0, len(folderIDs)+1)
	for i := range folderIDs {
		args = append(args, folderIDs[i])
	}
	args = append(args, limit)
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(folderIDs)), ",")
	// #nosec G202 -- concatenated text holds only "?" placeholders; values are bound
	rows, err := s.idxdb.Query(
		`SELECT message_id, folder_id, uid, sender, subject, received, read, size
		   FROM messages
		  WHERE deleted = 0 AND folder_id IN (`+placeholders+`)
		  ORDER BY received DESC, message_id DESC
		  LIMIT ?`,
		args...,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		rec, scanErr := scanSubscriptionCandidate(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func scanSubscriptionCandidate(rows rowScanner) (SubscriptionMessage, error) {
	var rec SubscriptionMessage
	var uid int64
	var received int64
	var readFlag int
	err := rows.Scan(&rec.MessageID, &rec.FolderID, &uid, &rec.Sender, &rec.Subject, &received, &readFlag, &rec.Size)
	if err != nil {
		return SubscriptionMessage{}, err
	}
	// #nosec G115 -- IMAP UID is stored in 32-bit range
	rec.UID = uint32(uid)
	if received > 0 {
		rec.Received = time.Unix(received, 0).UTC()
	}
	rec.Read = readFlag != 0
	return rec, nil
}

func (s *Store) readTransportHeadersBatch(messageIDs []int64) (map[int64]string, error) {
	out := make(map[int64]string)
	for start := 0; start < len(messageIDs); start += categoriesChunk {
		end := min(start+categoriesChunk, len(messageIDs))
		if err := s.readTransportHeadersChunk(messageIDs[start:end], out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (s *Store) readTransportHeadersChunk(ids []int64, out map[int64]string) (err error) {
	tag := mapi.PrTransportMessageHeaders
	args := make([]any, 0, len(ids)+1)
	args = append(args, int64(uint32(tag)))
	for i := range ids {
		args = append(args, ids[i])
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
	// #nosec G202 -- concatenated text holds only "?" placeholders; values are bound
	rows, err := s.objdb.Query(
		`SELECT message_id, propval FROM message_properties WHERE proptag=? AND message_id IN (`+placeholders+`)`,
		args...,
	)
	if err != nil {
		return err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		id, raw, ok, scanErr := s.scanTransportHeaderRow(tag, rows)
		if scanErr != nil {
			return scanErr
		}
		if ok {
			out[id] = raw
		}
	}
	return rows.Err()
}

func (s *Store) scanTransportHeaderRow(tag mapi.PropTag, rows rowScanner) (int64, string, bool, error) {
	var id int64
	var col any
	if err := rows.Scan(&id, &col); err != nil {
		return 0, "", false, err
	}
	val, err := s.loadPropval(tag, col)
	if err != nil {
		return 0, "", false, err
	}
	raw, ok := val.(string)
	if !ok || raw == "" || !strings.Contains(strings.ToLower(raw), "list-unsubscribe:") {
		return id, "", false, nil
	}
	return id, raw, true, nil
}

func filterSubscriptionMessages(meta []SubscriptionMessage, headers map[int64]string) []SubscriptionMessage {
	var out []SubscriptionMessage
	for i := range meta {
		raw, ok := headers[meta[i].MessageID]
		if !ok {
			continue
		}
		item := meta[i]
		item.RawHeaders = raw
		out = append(out, item)
	}
	return out
}

// ListSubscriptionActions returns all stored unsubscribe states keyed by sub_key.
func (s *Store) ListSubscriptionActions() (out map[string]SubscriptionActionRecord, err error) {
	out = make(map[string]SubscriptionActionRecord)
	rows, err := s.objdb.Query(
		`SELECT sub_key, sender_email, list_id, status, method, target, unsubscribed_at, last_error, updated_at
		   FROM subscription_actions`,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var rec SubscriptionActionRecord
		if scanErr := rows.Scan(
			&rec.SubKey, &rec.SenderEmail, &rec.ListID, &rec.Status, &rec.Method,
			&rec.Target, &rec.UnsubscribedAt, &rec.LastError, &rec.UpdatedAt,
		); scanErr != nil {
			return nil, scanErr
		}
		out[rec.SubKey] = rec
	}
	return out, rows.Err()
}

// UpsertSubscriptionAction persists one sender or list unsubscribe state row.
func (s *Store) UpsertSubscriptionAction(rec SubscriptionActionRecord) error {
	updatedAt := rec.UpdatedAt
	if updatedAt <= 0 {
		updatedAt = time.Now().Unix()
	}
	_, err := s.objdb.Exec(
		`INSERT INTO subscription_actions (
		   sub_key, sender_email, list_id, status, method, target, unsubscribed_at, last_error, updated_at
		 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(sub_key) DO UPDATE SET
		   sender_email = excluded.sender_email,
		   list_id = excluded.list_id,
		   status = excluded.status,
		   method = excluded.method,
		   target = excluded.target,
		   unsubscribed_at = excluded.unsubscribed_at,
		   last_error = excluded.last_error,
		   updated_at = excluded.updated_at`,
		rec.SubKey, rec.SenderEmail, rec.ListID, rec.Status, rec.Method,
		rec.Target, rec.UnsubscribedAt, rec.LastError, updatedAt,
	)
	return err
}

// DeleteSubscriptionAction removes a stored unsubscribe state row by sub_key.
func (s *Store) DeleteSubscriptionAction(subKey string) error {
	_, err := s.objdb.Exec(`DELETE FROM subscription_actions WHERE sub_key = ?`, subKey)
	return err
}
