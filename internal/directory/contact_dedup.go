package directory

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Policy bounds for contact deduplication and enrichment.
const (
	DefaultContactDedupThreshold    = 0.85
	MinContactDedupThreshold        = 0.60
	MaxContactDedupThreshold        = 1.00
	DefaultContactDedupMaxMailScan  = 200
	MinContactDedupMaxMailScan      = 10
	MaxContactDedupMaxMailScan      = 1000
	DefaultContactDedupUndoDays     = 30
	MinContactDedupUndoDays         = 1
	MaxContactDedupUndoDays         = 365
	DefaultContactMergeHistoryLimit = 50
	MaxContactMergeHistoryLimit     = 200
)

// ErrContactMergeNotFound indicates no matching merge history record exists for the mailbox.
var ErrContactMergeNotFound = errors.New("directory: contact merge record not found")

// ContactDedupSettings holds the singleton operator policy for contact deduplication and enrichment.
type ContactDedupSettings struct {
	Enabled                 bool    `json:"enabled"`
	AllowGALEnrichment      bool    `json:"allow_gal_enrichment"`
	AllowMailEnrichment     bool    `json:"allow_mail_enrichment"`
	AllowCrossFolder        bool    `json:"allow_cross_folder"`
	NameSimilarityThreshold float64 `json:"name_similarity_threshold"`
	MaxMailScanMessages     int     `json:"max_mail_scan_messages"`
	UndoRetentionDays       int     `json:"undo_retention_days"`
	UpdatedAt               int64   `json:"updated_at"`
}

// DefaultContactDedupSettings returns balanced defaults with local enrichment and cross-folder scan allowed.
func DefaultContactDedupSettings() ContactDedupSettings {
	return ContactDedupSettings{
		Enabled:                 true,
		AllowGALEnrichment:      true,
		AllowMailEnrichment:     true,
		AllowCrossFolder:        true,
		NameSimilarityThreshold: DefaultContactDedupThreshold,
		MaxMailScanMessages:     DefaultContactDedupMaxMailScan,
		UndoRetentionDays:       DefaultContactDedupUndoDays,
	}
}

// ValidateContactDedupSettings checks numeric policy bounds.
func ValidateContactDedupSettings(s ContactDedupSettings) error {
	if s.NameSimilarityThreshold < MinContactDedupThreshold || s.NameSimilarityThreshold > MaxContactDedupThreshold {
		return fmt.Errorf("directory: name_similarity_threshold must be between %.2f and %.2f", MinContactDedupThreshold, MaxContactDedupThreshold)
	}
	if s.MaxMailScanMessages < MinContactDedupMaxMailScan || s.MaxMailScanMessages > MaxContactDedupMaxMailScan {
		return fmt.Errorf("directory: max_mail_scan_messages must be between %d and %d", MinContactDedupMaxMailScan, MaxContactDedupMaxMailScan)
	}
	if s.UndoRetentionDays < MinContactDedupUndoDays || s.UndoRetentionDays > MaxContactDedupUndoDays {
		return fmt.Errorf("directory: undo_retention_days must be between %d and %d", MinContactDedupUndoDays, MaxContactDedupUndoDays)
	}
	return nil
}

// ContactMergeRecord represents one persisted contact merge operation with its undo snapshot.
type ContactMergeRecord struct {
	ID           int64   `json:"id"`
	MailboxEmail string  `json:"mailbox_email"`
	ActorEmail   string  `json:"actor_email"`
	PrimaryID    int64   `json:"primary_id"`
	SecondaryIDs []int64 `json:"secondary_ids"`
	PrimaryName  string  `json:"primary_name"`
	MergedCount  int     `json:"merged_count"`
	SnapshotJSON string  `json:"snapshot_json,omitempty"`
	Undone       bool    `json:"undone"`
	UndoneAt     int64   `json:"undone_at"`
	CreatedAt    int64   `json:"created_at"`
	ExpiresAt    int64   `json:"expires_at"`
}

// GetContactDedupSettings reads the singleton contact_dedup_settings row.
func (d *SQLDirectory) GetContactDedupSettings() (ContactDedupSettings, bool, error) {
	var s ContactDedupSettings
	err := d.db.QueryRow(
		`SELECT enabled, allow_gal_enrichment, allow_mail_enrichment, allow_cross_folder,
		        name_similarity_threshold, max_mail_scan_messages, undo_retention_days, updated_at
		   FROM contact_dedup_settings WHERE id = 1`,
	).Scan(
		&s.Enabled, &s.AllowGALEnrichment, &s.AllowMailEnrichment, &s.AllowCrossFolder,
		&s.NameSimilarityThreshold, &s.MaxMailScanMessages, &s.UndoRetentionDays, &s.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultContactDedupSettings(), false, nil
	}
	if err != nil {
		return ContactDedupSettings{}, false, fmt.Errorf("directory: get contact_dedup_settings: %w", err)
	}
	return s, true, nil
}

// SetContactDedupSettings validates and persists the singleton contact_dedup_settings row.
func (d *SQLDirectory) SetContactDedupSettings(s ContactDedupSettings) error {
	if err := ValidateContactDedupSettings(s); err != nil {
		return err
	}
	now := time.Now().Unix()
	if _, err := d.db.Exec(
		`INSERT INTO contact_dedup_settings
		    (id, enabled, allow_gal_enrichment, allow_mail_enrichment, allow_cross_folder,
		     name_similarity_threshold, max_mail_scan_messages, undo_retention_days, updated_at)
		 VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		    enabled = VALUES(enabled),
		    allow_gal_enrichment = VALUES(allow_gal_enrichment),
		    allow_mail_enrichment = VALUES(allow_mail_enrichment),
		    allow_cross_folder = VALUES(allow_cross_folder),
		    name_similarity_threshold = VALUES(name_similarity_threshold),
		    max_mail_scan_messages = VALUES(max_mail_scan_messages),
		    undo_retention_days = VALUES(undo_retention_days),
		    updated_at = VALUES(updated_at)`,
		s.Enabled, s.AllowGALEnrichment, s.AllowMailEnrichment, s.AllowCrossFolder,
		s.NameSimilarityThreshold, s.MaxMailScanMessages, s.UndoRetentionDays, now,
	); err != nil {
		return fmt.Errorf("directory: set contact_dedup_settings: %w", err)
	}
	return nil
}

// CreateContactMergeRecord stores a merge history row and its undo snapshot.
func (d *SQLDirectory) CreateContactMergeRecord(rec ContactMergeRecord) (int64, error) {
	mailbox := strings.ToLower(strings.TrimSpace(rec.MailboxEmail))
	actor := strings.ToLower(strings.TrimSpace(rec.ActorEmail))
	if mailbox == "" || rec.PrimaryID <= 0 || strings.TrimSpace(rec.SnapshotJSON) == "" {
		return 0, errors.New("directory: mailbox_email, primary_id, and snapshot_json are required")
	}
	if actor == "" {
		actor = mailbox
	}
	secJSON, err := json.Marshal(rec.SecondaryIDs)
	if err != nil {
		return 0, fmt.Errorf("directory: encode secondary_ids: %w", err)
	}
	now := rec.CreatedAt
	if now <= 0 {
		now = time.Now().Unix()
	}
	exp := rec.ExpiresAt
	if exp <= now {
		exp = now + int64(DefaultContactDedupUndoDays)*86400
	}
	name := truncateRunes(strings.TrimSpace(rec.PrimaryName), 255)
	res, err := d.db.Exec(
		`INSERT INTO contact_merge_history
		    (mailbox_email, actor_email, primary_id, secondary_ids_json, primary_name,
		     merged_count, snapshot_json, undone, undone_at, created_at, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?)`,
		mailbox, actor, rec.PrimaryID, string(secJSON), name,
		rec.MergedCount, rec.SnapshotJSON, now, exp,
	)
	if err != nil {
		return 0, fmt.Errorf("directory: create contact_merge_history: %w", err)
	}
	return res.LastInsertId()
}

// ListContactMergeRecords returns recent non-expired merge history rows for one mailbox (without snapshot payloads).
func (d *SQLDirectory) ListContactMergeRecords(mailboxEmail string, limit int) (out []ContactMergeRecord, err error) {
	mailbox := strings.ToLower(strings.TrimSpace(mailboxEmail))
	if mailbox == "" {
		return nil, errors.New("directory: mailbox_email is required")
	}
	if limit <= 0 {
		limit = DefaultContactMergeHistoryLimit
	}
	if limit > MaxContactMergeHistoryLimit {
		limit = MaxContactMergeHistoryLimit
	}
	now := time.Now().Unix()
	rows, err := d.db.Query(
		`SELECT id, mailbox_email, actor_email, primary_id, secondary_ids_json,
		        primary_name, merged_count, undone, undone_at, created_at, expires_at
		   FROM contact_merge_history
		  WHERE mailbox_email = ? AND expires_at > ?
		  ORDER BY created_at DESC, id DESC
		  LIMIT ?`,
		mailbox, now, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("directory: list contact_merge_history: %w", err)
	}
	defer func() {
		if cErr := rows.Close(); cErr != nil && err == nil {
			err = cErr
		}
	}()
	out = []ContactMergeRecord{}
	for rows.Next() {
		rec, scanErr := scanMergeRecordSummary(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func scanMergeRecordSummary(rows *sql.Rows) (ContactMergeRecord, error) {
	var rec ContactMergeRecord
	var secJSON string
	if err := rows.Scan(
		&rec.ID, &rec.MailboxEmail, &rec.ActorEmail, &rec.PrimaryID, &secJSON,
		&rec.PrimaryName, &rec.MergedCount, &rec.Undone, &rec.UndoneAt, &rec.CreatedAt, &rec.ExpiresAt,
	); err != nil {
		return ContactMergeRecord{}, err
	}
	if err := decodeSecondaryIDs(secJSON, &rec.SecondaryIDs); err != nil {
		return ContactMergeRecord{}, err
	}
	return rec, nil
}

// GetContactMergeRecordForMailbox loads one non-expired merge history row scoped strictly to mailboxEmail.
func (d *SQLDirectory) GetContactMergeRecordForMailbox(id int64, mailboxEmail string) (ContactMergeRecord, bool, error) {
	mailbox := strings.ToLower(strings.TrimSpace(mailboxEmail))
	if id <= 0 || mailbox == "" {
		return ContactMergeRecord{}, false, nil
	}
	var rec ContactMergeRecord
	var secJSON string
	err := d.db.QueryRow(
		`SELECT id, mailbox_email, actor_email, primary_id, secondary_ids_json,
		        primary_name, merged_count, snapshot_json, undone, undone_at, created_at, expires_at
		   FROM contact_merge_history
		  WHERE id = ? AND mailbox_email = ? AND expires_at > ?`,
		id, mailbox, time.Now().Unix(),
	).Scan(
		&rec.ID, &rec.MailboxEmail, &rec.ActorEmail, &rec.PrimaryID, &secJSON,
		&rec.PrimaryName, &rec.MergedCount, &rec.SnapshotJSON, &rec.Undone, &rec.UndoneAt, &rec.CreatedAt, &rec.ExpiresAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return ContactMergeRecord{}, false, nil
	}
	if err != nil {
		return ContactMergeRecord{}, false, fmt.Errorf("directory: get contact_merge_history: %w", err)
	}
	if err := decodeSecondaryIDs(secJSON, &rec.SecondaryIDs); err != nil {
		return ContactMergeRecord{}, false, err
	}
	return rec, true, nil
}

// MarkContactMergeUndone marks a merge history row as undone atomically; returns false if already undone or missing.
func (d *SQLDirectory) MarkContactMergeUndone(id int64, mailboxEmail string) (bool, error) {
	mailbox := strings.ToLower(strings.TrimSpace(mailboxEmail))
	if id <= 0 || mailbox == "" {
		return false, nil
	}
	res, err := d.db.Exec(
		`UPDATE contact_merge_history
		    SET undone = 1, undone_at = ?
		  WHERE id = ? AND mailbox_email = ? AND undone = 0`,
		time.Now().Unix(), id, mailbox,
	)
	if err != nil {
		return false, fmt.Errorf("directory: mark contact_merge_history undone: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected > 0, nil
}

// PruneContactMergeRecords deletes expired contact_merge_history rows and returns the deleted count.
func (d *SQLDirectory) PruneContactMergeRecords(now int64) (int64, error) {
	if now <= 0 {
		now = time.Now().Unix()
	}
	res, err := d.db.Exec(`DELETE FROM contact_merge_history WHERE expires_at <= ?`, now)
	if err != nil {
		return 0, fmt.Errorf("directory: prune contact_merge_history: %w", err)
	}
	return res.RowsAffected()
}

func decodeSecondaryIDs(raw string, dst *[]int64) error {
	if strings.TrimSpace(raw) == "" {
		*dst = []int64{}
		return nil
	}
	if err := json.Unmarshal([]byte(raw), dst); err != nil {
		return fmt.Errorf("directory: decode secondary_ids: %w", err)
	}
	return nil
}
