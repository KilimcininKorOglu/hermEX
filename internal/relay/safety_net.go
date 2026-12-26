package relay

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"time"
)

// Safety Net delivery kinds.
const (
	SafetyNetKindLocal = "local"
	SafetyNetKindRelay = "relay"

	defaultSafetyNetLimit = 50
	maxSafetyNetLimit     = 500
	maxSafetyNetHdrLen    = 500
)

var (
	// ErrSafetyNetCapacity reports that a payload exceeds the configured storage cap even after pruning oldest items.
	ErrSafetyNetCapacity = errors.New("relay: safety net storage capacity exceeded")
	// ErrSafetyNetCorrupt reports a SHA-256 integrity mismatch on a stored recovery payload.
	ErrSafetyNetCorrupt = errors.New("relay: safety net payload integrity check failed")
)

// SafetyNetEntry represents one retained post-delivery recovery copy.
// Body is populated only on single-record fetches with includeBody=true.
type SafetyNetEntry struct {
	ID              int64  `json:"id"`
	Kind            string `json:"kind"`
	NodeID          int    `json:"node_id"`
	EnvelopeFrom    string `json:"envelope_from"`
	Recipient       string `json:"recipient"`
	RecipientDomain string `json:"recipient_domain"`
	MessageID       string `json:"message_id"`
	Subject         string `json:"subject"`
	SizeBytes       int    `json:"size_bytes"`
	SHA256          string `json:"sha256"`
	TargetHost      string `json:"target_host,omitempty"`
	SourceQueueID   int64  `json:"source_queue_id,omitempty"`
	DeliveredAt     int64  `json:"delivered_at"`
	ExpiresAt       int64  `json:"expires_at"`
	ReplayCount     int    `json:"replay_count"`
	LastReplayedAt  int64  `json:"last_replayed_at,omitempty"`
	IntegrityOK     *bool  `json:"integrity_ok,omitempty"`
	Body            []byte `json:"-"`
}

// SafetyNetRecordInput carries the fields captured after a successful local or relay delivery.
type SafetyNetRecordInput struct {
	Kind            string
	NodeID          int
	EnvelopeFrom    string
	Recipient       string
	Body            []byte
	TargetHost      string
	SourceQueueID   int64
	DeliveredAt     time.Time
	Retention       time.Duration
	MaxMessageBytes int64
	MaxStorageBytes int64
}

// SafetyNetFilter narrows Safety Net listing and bulk replay queries.
type SafetyNetFilter struct {
	Kind            string
	NodeID          *int
	EnvelopeFrom    string
	Recipient       string
	RecipientDomain string
	MessageID       string
	SinceUnix       int64
	UntilUnix       int64
	Limit           int
}

// SafetyNetStats summarizes current Safety Net occupancy and retention span.
type SafetyNetStats struct {
	TotalCount  int64 `json:"total_count"`
	LocalCount  int64 `json:"local_count"`
	RelayCount  int64 `json:"relay_count"`
	TotalBytes  int64 `json:"total_bytes"`
	OldestUnix  int64 `json:"oldest_unix,omitempty"`
	NewestUnix  int64 `json:"newest_unix,omitempty"`
	ExpiredRows int64 `json:"expired_rows"`
}

// NormalizeSafetyNetKind validates and lowercases an optional Safety Net kind filter.
func NormalizeSafetyNetKind(raw string) (string, error) {
	k := strings.ToLower(strings.TrimSpace(raw))
	switch k {
	case "", "all":
		return "", nil
	case SafetyNetKindLocal, SafetyNetKindRelay:
		return k, nil
	default:
		return "", fmt.Errorf("relay: invalid safety net kind %q", raw)
	}
}

func extractSafetyNetHeaders(body []byte) (msgID, subject string) {
	msg, err := mail.ReadMessage(bytes.NewReader(body))
	if err != nil {
		return "", ""
	}
	msgID = clampHdr(msg.Header.Get("Message-ID"))
	subject = clampHdr(msg.Header.Get("Subject"))
	return msgID, subject
}

func clampHdr(raw string) string {
	s := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(raw, "\r", " "), "\n", " "))
	if len(s) > maxSafetyNetHdrLen {
		return s[:maxSafetyNetHdrLen]
	}
	return s
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func recipientDomain(addr string) string {
	trimmed := strings.ToLower(strings.TrimSpace(addr))
	if at := strings.LastIndexByte(trimmed, '@'); at >= 0 && at+1 < len(trimmed) {
		return trimmed[at+1:]
	}
	return ""
}

// VerifySafetyNetDigest verifies that e.Body matches the stored SHA-256 digest.
func VerifySafetyNetDigest(e SafetyNetEntry) bool {
	if e.SHA256 == "" {
		return false
	}
	return strings.EqualFold(sha256Hex(e.Body), e.SHA256)
}

func (s *Spool) makeSafetyNetSpace(nowUnix int64, incoming, maxTotal int64) error {
	if maxTotal <= 0 {
		return nil
	}
	if incoming > maxTotal {
		return ErrSafetyNetCapacity
	}
	if _, err := s.PurgeExpiredSafetyNet(time.Unix(nowUnix, 0)); err != nil {
		return err
	}
	tbl := s.table("safety_net")
	for range 64 {
		var total int64
		// #nosec G202 -- s.table returns fixed literal table name
		if err := s.db.QueryRow(`SELECT COALESCE(SUM(size_bytes), 0) FROM ` + tbl).Scan(&total); err != nil {
			return err
		}
		if total+incoming <= maxTotal {
			return nil
		}
		evicted, err := s.evictOldestSafetyNetBatch(50)
		if err != nil {
			return err
		}
		if evicted == 0 {
			return ErrSafetyNetCapacity
		}
	}
	return ErrSafetyNetCapacity
}

func (s *Spool) evictOldestSafetyNetBatch(limit int) (int64, error) {
	tbl := s.table("safety_net")
	// #nosec G202 -- s.table returns fixed literal table name
	rows, err := s.db.Query(`SELECT id FROM `+tbl+` ORDER BY expires_at ASC, id ASC LIMIT ?`, limit)
	if err != nil {
		return 0, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if sErr := rows.Scan(&id); sErr != nil {
			if cErr := rows.Close(); cErr != nil {
				return 0, errors.Join(sErr, cErr)
			}
			return 0, sErr
		}
		ids = append(ids, id)
	}
	rErr := rows.Err()
	cErr := rows.Close()
	if rErr != nil || cErr != nil {
		return 0, errors.Join(rErr, cErr)
	}
	var deleted int64
	for _, id := range ids {
		ok, err := s.DeleteSafetyNet(id)
		if err != nil {
			return deleted, err
		}
		if ok {
			deleted++
		}
	}
	return deleted, nil
}

func normalizeSafetyNetRecord(in SafetyNetRecordInput) (kind, rcpt string, delivered time.Time, retention time.Duration, err error) {
	kind = strings.ToLower(strings.TrimSpace(in.Kind))
	if kind != SafetyNetKindLocal && kind != SafetyNetKindRelay {
		return "", "", time.Time{}, 0, fmt.Errorf("relay: invalid safety net kind %q", in.Kind)
	}
	rcpt = strings.ToLower(strings.TrimSpace(in.Recipient))
	if rcpt == "" || len(in.Body) == 0 {
		return "", "", time.Time{}, 0, errors.New("relay: safety net recipient and non-empty body are required")
	}
	if in.MaxMessageBytes > 0 && int64(len(in.Body)) > in.MaxMessageBytes {
		return "", "", time.Time{}, 0, ErrSafetyNetCapacity
	}
	delivered = in.DeliveredAt
	if delivered.IsZero() {
		delivered = time.Now()
	}
	retention = in.Retention
	if retention <= 0 {
		retention = 48 * time.Hour
	}
	return kind, rcpt, delivered, retention, nil
}

// RecordSafetyNet stores one post-delivery recovery copy with a SHA-256 digest and expiry.
func (s *Spool) RecordSafetyNet(in SafetyNetRecordInput) (int64, error) {
	kind, rcpt, delivered, retention, err := normalizeSafetyNetRecord(in)
	if err != nil {
		return 0, err
	}
	if err := s.makeSafetyNetSpace(delivered.Unix(), int64(len(in.Body)), in.MaxStorageBytes); err != nil {
		return 0, err
	}
	msgID, subject := extractSafetyNetHeaders(in.Body)
	sum := sha256Hex(in.Body)
	tbl := s.table("safety_net")
	// #nosec G202 -- s.table returns fixed literal table name
	res, err := s.db.Exec(
		`INSERT INTO `+tbl+`
		 (kind, node_id, envelope_from, recipient, recipient_domain, message_id_hdr, subject, body, size_bytes, sha256, target_host, source_queue_id, delivered_at, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		kind, in.NodeID, strings.ToLower(strings.TrimSpace(in.EnvelopeFrom)), rcpt, recipientDomain(rcpt),
		msgID, subject, in.Body, len(in.Body), sum, clampHdr(in.TargetHost), in.SourceQueueID,
		delivered.Unix(), delivered.Add(retention).Unix(),
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func buildSafetyNetWhere(f SafetyNetFilter) (string, []any, error) {
	kind, err := NormalizeSafetyNetKind(f.Kind)
	if err != nil {
		return "", nil, err
	}
	var parts []string
	var args []any
	addSafetyNetEq(&parts, &args, "kind", kind)
	if f.NodeID != nil {
		parts = append(parts, "node_id = ?")
		args = append(args, *f.NodeID)
	}
	addSafetyNetEq(&parts, &args, "envelope_from", strings.ToLower(strings.TrimSpace(f.EnvelopeFrom)))
	addSafetyNetEq(&parts, &args, "recipient", strings.ToLower(strings.TrimSpace(f.Recipient)))
	addSafetyNetEq(&parts, &args, "recipient_domain", strings.ToLower(strings.TrimSpace(f.RecipientDomain)))
	addSafetyNetEq(&parts, &args, "message_id_hdr", strings.TrimSpace(f.MessageID))
	if f.SinceUnix > 0 {
		parts = append(parts, "delivered_at >= ?")
		args = append(args, f.SinceUnix)
	}
	if f.UntilUnix > 0 {
		parts = append(parts, "delivered_at <= ?")
		args = append(args, f.UntilUnix)
	}
	if len(parts) == 0 {
		return "", nil, nil
	}
	return " WHERE " + strings.Join(parts, " AND "), args, nil
}

func addSafetyNetEq(parts *[]string, args *[]any, col, val string) {
	if val == "" {
		return
	}
	*parts = append(*parts, col+" = ?")
	*args = append(*args, val)
}

func clampSafetyNetLimit(limit int) int {
	if limit <= 0 {
		return defaultSafetyNetLimit
	}
	if limit > maxSafetyNetLimit {
		return maxSafetyNetLimit
	}
	return limit
}

// ListSafetyNet returns Safety Net metadata rows matching f without loading message bodies.
func (s *Spool) ListSafetyNet(f SafetyNetFilter) (out []SafetyNetEntry, err error) {
	where, args, err := buildSafetyNetWhere(f)
	if err != nil {
		return nil, err
	}
	args = append(args, clampSafetyNetLimit(f.Limit))
	tbl := s.table("safety_net")
	// #nosec G202 -- s.table returns fixed literal table name and parameterized where clauses
	rows, err := s.db.Query(
		`SELECT id, kind, node_id, envelope_from, recipient, recipient_domain, message_id_hdr,
		        subject, size_bytes, sha256, target_host, source_queue_id, delivered_at, expires_at,
		        replay_count, last_replayed_at
		   FROM `+tbl+where+`
		  ORDER BY delivered_at DESC, id DESC
		  LIMIT ?`,
		args...,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = make([]SafetyNetEntry, 0)
	for rows.Next() {
		var e SafetyNetEntry
		if sErr := rows.Scan(
			&e.ID, &e.Kind, &e.NodeID, &e.EnvelopeFrom, &e.Recipient, &e.RecipientDomain,
			&e.MessageID, &e.Subject, &e.SizeBytes, &e.SHA256, &e.TargetHost, &e.SourceQueueID,
			&e.DeliveredAt, &e.ExpiresAt, &e.ReplayCount, &e.LastReplayedAt,
		); sErr != nil {
			return nil, sErr
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// GetSafetyNet loads one recovery record, optionally fetching and verifying its payload digest.
func (s *Spool) GetSafetyNet(id int64, includeBody bool) (SafetyNetEntry, bool, error) {
	if id <= 0 {
		return SafetyNetEntry{}, false, errors.New("relay: invalid safety net id")
	}
	tbl := s.table("safety_net")
	cols := `id, kind, node_id, envelope_from, recipient, recipient_domain, message_id_hdr,
	         subject, size_bytes, sha256, target_host, source_queue_id, delivered_at, expires_at,
	         replay_count, last_replayed_at`
	if includeBody {
		cols += `, body`
	}
	var e SafetyNetEntry
	// #nosec G202 -- s.table returns fixed literal table name
	row := s.db.QueryRow(`SELECT `+cols+` FROM `+tbl+` WHERE id = ?`, id)
	var err error
	if includeBody {
		err = row.Scan(
			&e.ID, &e.Kind, &e.NodeID, &e.EnvelopeFrom, &e.Recipient, &e.RecipientDomain,
			&e.MessageID, &e.Subject, &e.SizeBytes, &e.SHA256, &e.TargetHost, &e.SourceQueueID,
			&e.DeliveredAt, &e.ExpiresAt, &e.ReplayCount, &e.LastReplayedAt, &e.Body,
		)
	} else {
		err = row.Scan(
			&e.ID, &e.Kind, &e.NodeID, &e.EnvelopeFrom, &e.Recipient, &e.RecipientDomain,
			&e.MessageID, &e.Subject, &e.SizeBytes, &e.SHA256, &e.TargetHost, &e.SourceQueueID,
			&e.DeliveredAt, &e.ExpiresAt, &e.ReplayCount, &e.LastReplayedAt,
		)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return SafetyNetEntry{}, false, nil
	}
	if err != nil {
		return SafetyNetEntry{}, false, err
	}
	if includeBody {
		ok := VerifySafetyNetDigest(e)
		e.IntegrityOK = &ok
		if !ok {
			return e, true, ErrSafetyNetCorrupt
		}
	}
	return e, true, nil
}

// SafetyNetStats returns aggregate counts, bytes, and timestamp span for the Safety Net store.
func (s *Spool) SafetyNetStats(now time.Time) (SafetyNetStats, error) {
	if now.IsZero() {
		now = time.Now()
	}
	tbl := s.table("safety_net")
	var st SafetyNetStats
	// #nosec G202 -- s.table returns fixed literal table name
	err := s.db.QueryRow(
		`SELECT COUNT(*),
		        COALESCE(SUM(CASE WHEN kind = 'local' THEN 1 ELSE 0 END), 0),
		        COALESCE(SUM(CASE WHEN kind = 'relay' THEN 1 ELSE 0 END), 0),
		        COALESCE(SUM(size_bytes), 0),
		        COALESCE(MIN(delivered_at), 0),
		        COALESCE(MAX(delivered_at), 0),
		        COALESCE(SUM(CASE WHEN expires_at <= ? THEN 1 ELSE 0 END), 0)
		   FROM `+tbl,
		now.Unix(),
	).Scan(&st.TotalCount, &st.LocalCount, &st.RelayCount, &st.TotalBytes, &st.OldestUnix, &st.NewestUnix, &st.ExpiredRows)
	return st, err
}

// MarkSafetyNetReplayed increments replay_count and records last_replayed_at on id.
func (s *Spool) MarkSafetyNetReplayed(id int64, now time.Time) error {
	if now.IsZero() {
		now = time.Now()
	}
	tbl := s.table("safety_net")
	// #nosec G202 -- s.table returns fixed literal table name
	return execRelayStmt(s.db, `UPDATE `+tbl+` SET replay_count = replay_count + 1, last_replayed_at = ? WHERE id = ?`, now.Unix(), id)
}

// PurgeExpiredSafetyNet deletes rows whose expires_at <= now.
func (s *Spool) PurgeExpiredSafetyNet(now time.Time) (int64, error) {
	if now.IsZero() {
		now = time.Now()
	}
	tbl := s.table("safety_net")
	// #nosec G202 -- s.table returns fixed literal table name
	res, err := s.db.Exec(`DELETE FROM `+tbl+` WHERE expires_at <= ?`, now.Unix())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// PurgeAllSafetyNet removes every retained Safety Net record.
func (s *Spool) PurgeAllSafetyNet() (int64, error) {
	tbl := s.table("safety_net")
	// #nosec G202 -- s.table returns fixed literal table name
	res, err := s.db.Exec(`DELETE FROM ` + tbl)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DeleteSafetyNet removes one Safety Net record by id.
func (s *Spool) DeleteSafetyNet(id int64) (bool, error) {
	tbl := s.table("safety_net")
	// #nosec G202 -- s.table returns fixed literal table name
	res, err := s.db.Exec(`DELETE FROM `+tbl+` WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}
