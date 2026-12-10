package directory

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

// IMAPMetadataEntry represents one RFC 5464 / RFC 6785 server metadata entry.
type IMAPMetadataEntry struct {
	Name      string
	Value     string
	UpdatedAt int64
}

// GetIMAPServerMetadata fetches one server-wide RFC 5464 metadata entry.
func (d *SQLDirectory) GetIMAPServerMetadata(entry string) (string, bool, error) {
	norm := strings.ToLower(strings.TrimSpace(entry))
	var val string
	err := d.db.QueryRow(
		`SELECT value FROM imap_server_metadata WHERE entry_name = ?`, norm,
	).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return val, true, nil
}

// ListIMAPServerMetadata returns all stored server metadata entries matching prefix
// (exact entry or descendant under prefix + "/").
func (d *SQLDirectory) ListIMAPServerMetadata(prefix string) (out []IMAPMetadataEntry, err error) {
	norm := strings.ToLower(strings.TrimSpace(prefix))
	var rows *sql.Rows
	if norm == "" {
		rows, err = d.db.Query(`SELECT entry_name, value, updated_at FROM imap_server_metadata ORDER BY entry_name`)
	} else {
		rows, err = d.db.Query(
			`SELECT entry_name, value, updated_at FROM imap_server_metadata
			  WHERE entry_name = ? OR entry_name LIKE ? ORDER BY entry_name`,
			norm, norm+"/%",
		)
	}
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var e IMAPMetadataEntry
		if scanErr := rows.Scan(&e.Name, &e.Value, &e.UpdatedAt); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// SetIMAPServerMetadata stores or deletes (when value is nil) one server metadata entry.
func (d *SQLDirectory) SetIMAPServerMetadata(entry string, value *string) error {
	norm := strings.ToLower(strings.TrimSpace(entry))
	if value == nil {
		_, err := d.db.Exec(`DELETE FROM imap_server_metadata WHERE entry_name = ?`, norm)
		return err
	}
	_, err := d.db.Exec(
		`INSERT INTO imap_server_metadata (entry_name, value, updated_at)
		 VALUES (?, ?, ?)
		 ON DUPLICATE KEY UPDATE value = VALUES(value), updated_at = VALUES(updated_at)`,
		norm, *value, time.Now().UnixMilli(),
	)
	return err
}
