package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ErrUndoSendLimitReached reports that a user already holds the maximum allowed
// number of pending Undo Send messages.
var ErrUndoSendLimitReached = errors.New("directory: pending undo send limit reached")

// UndoSend status values stored in undo_send_queue.
const (
	UndoSendStatusPending  = "pending"
	UndoSendStatusClaimed  = "claimed"
	UndoSendStatusSent     = "sent"
	UndoSendStatusCanceled = "canceled"
	UndoSendStatusFailed   = "failed"
)

// UndoSendRecord represents a full persistent Undo Send queue item.
type UndoSendRecord struct {
	ID             string
	UserEmail      string
	MailboxPath    string
	NodeID         int
	Kind           string
	RecipientsJSON string
	RawBody        []byte
	DraftRaw       []byte
	DraftID        string
	DLPOptsJSON    string
	DeliverAfterMS int64
	Status         string
	ClaimedBy      string
	ClaimedAt      int64
	LastError      string
	CreatedAt      int64
	UpdatedAt      int64
}

// UndoSendSummary carries non-secret metadata for listing pending Undo Send jobs.
type UndoSendSummary struct {
	ID             string `json:"id"`
	Kind           string `json:"kind"`
	RecipientsJSON string `json:"recipients_json"`
	DeliverAfterMS int64  `json:"deliver_after_ms"`
	CreatedAt      int64  `json:"created_at"`
}

func normUndoEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

func validateUndoInsert(rec UndoSendRecord) error {
	if strings.TrimSpace(rec.ID) == "" || len(rec.ID) > 64 {
		return errors.New("directory: invalid undo send id")
	}
	if normUndoEmail(rec.UserEmail) == "" {
		return errors.New("directory: user_email is required")
	}
	if strings.TrimSpace(rec.MailboxPath) == "" {
		return errors.New("directory: mailbox_path is required")
	}
	if len(rec.RawBody) == 0 {
		return errors.New("directory: raw_body is required")
	}
	return nil
}

// EnqueueUndoSend atomically verifies maxPerUser, wraps payloads using KeyWrapSecret,
// and persists a pending Undo Send row in MariaDB.
func (d *SQLDirectory) EnqueueUndoSend(rec UndoSendRecord, maxPerUser int) (err error) {
	normRec, rawEnc, draftEnc, err := d.prepareUndoInsert(rec)
	if err != nil {
		return err
	}
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)

	if qErr := checkUndoUserQuotaTx(tx, normRec.UserEmail, maxPerUser); qErr != nil {
		return qErr
	}
	now := time.Now().Unix()
	res, execErr := tx.Exec(
		`INSERT INTO undo_send_queue (
			id, user_email, mailbox_path, node_id, kind, recipients_json,
			raw_body_enc, draft_raw_enc, draft_id, dlp_opts_json, deliver_after,
			status, claimed_by, claimed_at, last_error, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', 0, '', ?, ?)`,
		normRec.ID, normRec.UserEmail, normRec.MailboxPath, normRec.NodeID, normRec.Kind, normRec.RecipientsJSON,
		rawEnc, draftEnc, normRec.DraftID, normRec.DLPOptsJSON, normRec.DeliverAfterMS,
		UndoSendStatusPending, now, now,
	)
	if execErr != nil || res == nil {
		return fmt.Errorf("directory: enqueue undo send: err=%v res=%v", execErr, res)
	}
	return tx.Commit()
}

func (d *SQLDirectory) prepareUndoInsert(rec UndoSendRecord) (UndoSendRecord, []byte, []byte, error) {
	if vErr := validateUndoInsert(rec); vErr != nil {
		return UndoSendRecord{}, nil, nil, vErr
	}
	rec.UserEmail = normUndoEmail(rec.UserEmail)
	if rec.Kind == "" {
		rec.Kind = "mail"
	}
	if rec.RecipientsJSON == "" {
		rec.RecipientsJSON = "[]"
	}
	rawEnc, err := d.wrapKey(wrapUndoSendRaw, string(rec.RawBody))
	if err != nil {
		return UndoSendRecord{}, nil, nil, err
	}
	draftEnc, err := d.wrapKey(wrapUndoSendDraft, string(rec.DraftRaw))
	if err != nil {
		return UndoSendRecord{}, nil, nil, err
	}
	return rec, []byte(rawEnc), []byte(draftEnc), nil
}

func checkUndoUserQuotaTx(tx *sql.Tx, email string, maxPerUser int) error {
	if maxPerUser <= 0 {
		return nil
	}
	var cnt int
	if sErr := tx.QueryRow(
		`SELECT COUNT(*) FROM undo_send_queue WHERE LOWER(user_email) = ? AND status = ? FOR UPDATE`,
		email, UndoSendStatusPending,
	).Scan(&cnt); sErr != nil {
		return sErr
	}
	if cnt >= maxPerUser {
		return ErrUndoSendLimitReached
	}
	return nil
}

// CancelUndoSend atomically cancels a still-pending item owned by userEmail and
// returns the unwrapped record so the caller can recover it into Drafts.
func (d *SQLDirectory) CancelUndoSend(id, userEmail string) (rec UndoSendRecord, found bool, err error) {
	normID := strings.TrimSpace(id)
	email := normUndoEmail(userEmail)
	if normID == "" || email == "" {
		return UndoSendRecord{}, false, nil
	}
	tx, err := d.db.Begin()
	if err != nil {
		return UndoSendRecord{}, false, err
	}
	defer rollbackTx(tx, &err)

	var rawEnc, draftEnc []byte
	rec, rawEnc, draftEnc, found, err = scanUndoRow(tx.QueryRow(
		`SELECT id, user_email, mailbox_path, node_id, kind, recipients_json,
		        raw_body_enc, draft_raw_enc, draft_id, dlp_opts_json, deliver_after,
		        status, claimed_by, claimed_at, last_error, created_at, updated_at
		   FROM undo_send_queue
		  WHERE id = ? AND LOWER(user_email) = ? AND status = ?
		  FOR UPDATE`,
		normID, email, UndoSendStatusPending,
	).Scan)
	if err != nil || !found {
		return UndoSendRecord{}, false, err
	}
	res, uErr := tx.Exec(
		`UPDATE undo_send_queue SET status = ?, updated_at = ? WHERE id = ?`,
		UndoSendStatusCanceled, time.Now().Unix(), normID,
	)
	if uErr != nil || res == nil {
		return UndoSendRecord{}, false, fmt.Errorf("directory: cancel undo send: err=%v res=%v", uErr, res)
	}
	if err := tx.Commit(); err != nil {
		return UndoSendRecord{}, false, err
	}
	return d.unwrapUndoPayloads(rec, rawEnc, draftEnc)
}

type undoRawPair struct {
	rec   UndoSendRecord
	raw   []byte
	draft []byte
}

// ClaimDueUndoSends leases up to limit due pending Undo Send jobs without
// blocking concurrent pods via FOR UPDATE SKIP LOCKED.
func (d *SQLDirectory) ClaimDueUndoSends(nowMS int64, workerID string, limit int) (out []UndoSendRecord, err error) {
	if limit <= 0 {
		limit = 20
	}
	tx, err := d.db.Begin()
	if err != nil {
		return nil, err
	}
	defer rollbackTx(tx, &err)

	rows, err := tx.Query(
		`SELECT id, user_email, mailbox_path, node_id, kind, recipients_json,
		        raw_body_enc, draft_raw_enc, draft_id, dlp_opts_json, deliver_after,
		        status, claimed_by, claimed_at, last_error, created_at, updated_at
		   FROM undo_send_queue
		  WHERE status = ? AND deliver_after <= ?
		  ORDER BY deliver_after ASC
		  LIMIT ?
		  FOR UPDATE SKIP LOCKED`,
		UndoSendStatusPending, nowMS, limit,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)

	var pairs []undoRawPair
	for rows.Next() {
		r, rEnc, dEnc, ok, sErr := scanUndoRow(rows.Scan)
		if sErr != nil {
			return nil, sErr
		}
		if ok {
			pairs = append(pairs, undoRawPair{rec: r, raw: rEnc, draft: dEnc})
		}
	}
	if rErr := rows.Err(); rErr != nil {
		return nil, rErr
	}
	if err := markUndoClaimedTx(tx, pairs, workerID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return d.unwrapUndoPairs(pairs)
}

func markUndoClaimedTx(tx *sql.Tx, pairs []undoRawPair, workerID string) error {
	now := time.Now().Unix()
	for idx := range pairs {
		res, err := tx.Exec(
			`UPDATE undo_send_queue SET status = ?, claimed_by = ?, claimed_at = ?, updated_at = ? WHERE id = ?`,
			UndoSendStatusClaimed, workerID, now, now, pairs[idx].rec.ID,
		)
		if err != nil || res == nil {
			return fmt.Errorf("directory: claim undo send: err=%v res=%v", err, res)
		}
	}
	return nil
}

// ClaimUndoSendNow immediately claims a pending Undo Send item owned by userEmail
// so the user can bypass the remaining delay window.
func (d *SQLDirectory) ClaimUndoSendNow(id, userEmail, workerID string) (rec UndoSendRecord, found bool, err error) {
	normID := strings.TrimSpace(id)
	email := normUndoEmail(userEmail)
	if normID == "" || email == "" {
		return UndoSendRecord{}, false, nil
	}
	tx, err := d.db.Begin()
	if err != nil {
		return UndoSendRecord{}, false, err
	}
	defer rollbackTx(tx, &err)

	var rawEnc, draftEnc []byte
	rec, rawEnc, draftEnc, found, err = scanUndoRow(tx.QueryRow(
		`SELECT id, user_email, mailbox_path, node_id, kind, recipients_json,
		        raw_body_enc, draft_raw_enc, draft_id, dlp_opts_json, deliver_after,
		        status, claimed_by, claimed_at, last_error, created_at, updated_at
		   FROM undo_send_queue
		  WHERE id = ? AND LOWER(user_email) = ? AND status = ?
		  FOR UPDATE`,
		normID, email, UndoSendStatusPending,
	).Scan)
	if err != nil || !found {
		return UndoSendRecord{}, false, err
	}
	now := time.Now().Unix()
	res, uErr := tx.Exec(
		`UPDATE undo_send_queue SET status = ?, claimed_by = ?, claimed_at = ?, updated_at = ? WHERE id = ?`,
		UndoSendStatusClaimed, workerID, now, now, normID,
	)
	if uErr != nil || res == nil {
		return UndoSendRecord{}, false, fmt.Errorf("directory: claim undo send now: err=%v res=%v", uErr, res)
	}
	if err := tx.Commit(); err != nil {
		return UndoSendRecord{}, false, err
	}
	return d.unwrapUndoPayloads(rec, rawEnc, draftEnc)
}

// CompleteUndoSend transitions a claimed job to sent or failed.
func (d *SQLDirectory) CompleteUndoSend(id, status, lastErr string) error {
	normID := strings.TrimSpace(id)
	if normID == "" {
		return nil
	}
	if status != UndoSendStatusSent && status != UndoSendStatusFailed {
		return fmt.Errorf("directory: invalid undo send completion status %q", status)
	}
	if len(lastErr) > 512 {
		lastErr = lastErr[:512]
	}
	res, err := d.db.Exec(
		`UPDATE undo_send_queue SET status = ?, last_error = ?, updated_at = ? WHERE id = ? AND status = ?`,
		status, lastErr, time.Now().Unix(), normID, UndoSendStatusClaimed,
	)
	if res == nil && err == nil {
		return errors.New("directory: nil result completing undo send")
	}
	return err
}

// ListPendingUndoSends lists still-pending Undo Send jobs for userEmail ordered by delivery time.
func (d *SQLDirectory) ListPendingUndoSends(userEmail string) (out []UndoSendSummary, err error) {
	email := normUndoEmail(userEmail)
	if email == "" {
		return nil, nil
	}
	rows, err := d.db.Query(
		`SELECT id, kind, recipients_json, deliver_after, created_at
		   FROM undo_send_queue
		  WHERE LOWER(user_email) = ? AND status = ?
		  ORDER BY deliver_after ASC`,
		email, UndoSendStatusPending,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var s UndoSendSummary
		if sErr := rows.Scan(&s.ID, &s.Kind, &s.RecipientsJSON, &s.DeliverAfterMS, &s.CreatedAt); sErr != nil {
			return nil, sErr
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// CountPendingUndoSends returns the cluster-wide count of pending Undo Send rows.
func (d *SQLDirectory) CountPendingUndoSends() (int, error) {
	var cnt int
	err := d.db.QueryRow(`SELECT COUNT(*) FROM undo_send_queue WHERE status = ?`, UndoSendStatusPending).Scan(&cnt)
	return cnt, err
}

// ReclaimStaleUndoSends releases claimed rows older than staleBeforeUnix back to pending.
func (d *SQLDirectory) ReclaimStaleUndoSends(staleBeforeUnix int64) (int64, error) {
	res, err := d.db.Exec(
		`UPDATE undo_send_queue
		    SET status = ?, claimed_by = '', claimed_at = 0, updated_at = ?
		  WHERE status = ? AND claimed_at > 0 AND claimed_at < ?`,
		UndoSendStatusPending, time.Now().Unix(), UndoSendStatusClaimed, staleBeforeUnix,
	)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// PruneOldUndoSends deletes finished (sent/canceled/failed) rows updated before olderThanUnix.
func (d *SQLDirectory) PruneOldUndoSends(olderThanUnix int64) (int64, error) {
	res, err := d.db.Exec(
		`DELETE FROM undo_send_queue
		  WHERE status IN (?, ?, ?) AND updated_at < ?`,
		UndoSendStatusSent, UndoSendStatusCanceled, UndoSendStatusFailed, olderThanUnix,
	)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func scanUndoRow(scan func(dest ...any) error) (rec UndoSendRecord, rawEnc, draftEnc []byte, found bool, err error) {
	err = scan(
		&rec.ID, &rec.UserEmail, &rec.MailboxPath, &rec.NodeID, &rec.Kind, &rec.RecipientsJSON,
		&rawEnc, &draftEnc, &rec.DraftID, &rec.DLPOptsJSON, &rec.DeliverAfterMS,
		&rec.Status, &rec.ClaimedBy, &rec.ClaimedAt, &rec.LastError, &rec.CreatedAt, &rec.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return UndoSendRecord{}, nil, nil, false, nil
	}
	if err != nil {
		return UndoSendRecord{}, nil, nil, false, err
	}
	return rec, rawEnc, draftEnc, true, nil
}

func (d *SQLDirectory) unwrapUndoPayloads(rec UndoSendRecord, rawEnc, draftEnc []byte) (UndoSendRecord, bool, error) {
	rawDec, err := d.unwrapKey(wrapUndoSendRaw, string(rawEnc))
	if err != nil {
		return UndoSendRecord{}, false, err
	}
	draftDec, err := d.unwrapKey(wrapUndoSendDraft, string(draftEnc))
	if err != nil {
		return UndoSendRecord{}, false, err
	}
	rec.RawBody = []byte(rawDec.plain)
	rec.DraftRaw = []byte(draftDec.plain)
	return rec, true, nil
}

func (d *SQLDirectory) unwrapUndoPairs(pairs []undoRawPair) ([]UndoSendRecord, error) {
	out := make([]UndoSendRecord, 0, len(pairs))
	for idx := range pairs {
		item := pairs[idx]
		unwrapped, ok, err := d.unwrapUndoPayloads(item.rec, item.raw, item.draft)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, unwrapped)
		}
	}
	return out, nil
}
