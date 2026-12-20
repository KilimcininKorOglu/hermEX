package objectstore

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

// IMAPMetadataEntry stores one RFC 5464 mailbox metadata entry.
type IMAPMetadataEntry struct {
	FolderID  int64
	Name      string
	Value     string
	UpdatedAt int64
}

// GetIMAPMetadata reads a single RFC 5464 mailbox metadata entry.
func (s *Store) GetIMAPMetadata(folderID int64, entry string) (string, bool, error) {
	if s == nil || s.objdb == nil {
		return "", false, nil
	}
	norm := strings.ToLower(strings.TrimSpace(entry))
	var val string
	err := s.objdb.QueryRow(
		`SELECT value FROM imap_metadata WHERE folder_id = ? AND entry_name = ?`,
		folderID, norm,
	).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return val, true, nil
}

// ListIMAPMetadata lists all mailbox metadata entries matching prefix
// (exact entry or descendant under prefix + "/").
func (s *Store) ListIMAPMetadata(folderID int64, prefix string) (out []IMAPMetadataEntry, err error) {
	if s == nil || s.objdb == nil {
		return nil, nil
	}
	norm := strings.ToLower(strings.TrimSpace(prefix))
	var rows *sql.Rows
	if norm == "" {
		rows, err = s.objdb.Query(
			`SELECT folder_id, entry_name, value, updated_at
			   FROM imap_metadata WHERE folder_id = ? ORDER BY entry_name`,
			folderID,
		)
	} else {
		rows, err = s.objdb.Query(
			`SELECT folder_id, entry_name, value, updated_at
			   FROM imap_metadata WHERE folder_id = ? AND (entry_name = ? OR entry_name LIKE ?)
			  ORDER BY entry_name`,
			folderID, norm, norm+"/%",
		)
	}
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var e IMAPMetadataEntry
		if scanErr := rows.Scan(&e.FolderID, &e.Name, &e.Value, &e.UpdatedAt); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// SetIMAPMetadata sets or deletes (when value is nil) one mailbox metadata entry.
func (s *Store) SetIMAPMetadata(folderID int64, entry string, value *string) error {
	if s == nil || s.objdb == nil {
		return nil
	}
	norm := strings.ToLower(strings.TrimSpace(entry))
	if value == nil {
		if _, err := s.objdb.Exec(`DELETE FROM imap_metadata WHERE folder_id = ? AND entry_name = ?`, folderID, norm); err != nil {
			return err
		}
		s.publishChange("metadata", 0, norm)
		return nil
	}
	if _, err := s.objdb.Exec(
		`INSERT INTO imap_metadata (folder_id, entry_name, value, updated_at)
		 VALUES (?, ?, ?, ?)
		 ON CONFLICT(folder_id, entry_name) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		folderID, norm, *value, time.Now().UnixMilli(),
	); err != nil {
		return err
	}
	s.publishChange("metadata", 0, norm)
	return nil
}

// CopyIMAPMetadata copies all mailbox metadata entries from srcFolderID to dstFolderID.
func (s *Store) CopyIMAPMetadata(srcFolderID, dstFolderID int64) error {
	if s == nil || s.objdb == nil || srcFolderID == dstFolderID {
		return nil
	}
	_, err := s.objdb.Exec(
		`INSERT INTO imap_metadata (folder_id, entry_name, value, updated_at)
		 SELECT ?, entry_name, value, updated_at FROM imap_metadata WHERE folder_id = ?
		 ON CONFLICT(folder_id, entry_name) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		dstFolderID, srcFolderID,
	)
	return err
}
