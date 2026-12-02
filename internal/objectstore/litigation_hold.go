package objectstore

import (
	"database/sql"
	"errors"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/oxcmail"
)

// Message deletion lifecycle states stored in messages.is_deleted.
const (
	DeletedStateLive        = 0
	DeletedStateRecoverable = 1
	DeletedStatePurgedHeld  = 2
)

const (
	defaultHeldListLimit = 500
	maxHeldListLimit     = 5000
)

// HeldItem describes one preserved deleted item visible to eDiscovery / Admin
// inspection (covering both Recoverable Items is_deleted=1 and user-purged
// Litigation Hold Purges is_deleted=2).
type HeldItem struct {
	MessageID    int64     `json:"message_id"`
	FolderID     int64     `json:"folder_id"`
	State        int       `json:"state"`
	Subject      string    `json:"subject"`
	Sender       string    `json:"sender"`
	DeliveryTime time.Time `json:"delivery_time"`
	DeletedAt    time.Time `json:"deleted_at"`
	Size         int64     `json:"size"`
}

// PurgeToHold moves a soft-deleted item (is_deleted=1) in folderID into the
// hidden Litigation Hold Purges layer (is_deleted=2). The item disappears from
// user-visible Recoverable Items while preserving message rows, properties,
// and cid/ blobs for eDiscovery export.
func (s *Store) PurgeToHold(folderID, messageID int64) (err error) {
	tx, err := s.objdb.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)

	var parent int64
	var isDeleted int
	scanErr := tx.QueryRow(
		`SELECT parent_fid, is_deleted FROM messages WHERE message_id=?`,
		messageID).Scan(&parent, &isDeleted)
	if errors.Is(scanErr, sql.ErrNoRows) {
		return ErrNotFound
	}
	if scanErr != nil {
		return scanErr
	}
	if parent != folderID || isDeleted != DeletedStateRecoverable {
		return ErrNotFound
	}

	cn, err := allocateCN(tx)
	if err != nil {
		return err
	}
	// #nosec G115 -- SQLite stores uint64 change_number in signed 64-bit column
	if _, execErr := tx.Exec(
		`UPDATE messages SET is_deleted=?, change_number=? WHERE message_id=?`,
		DeletedStatePurgedHeld, int64(cn), messageID); execErr != nil {
		return execErr
	}
	if err := tx.Commit(); err != nil {
		return err
	}

	if ensureErr := s.ensureDeletedOnProp(messageID); ensureErr != nil {
		return ensureErr
	}
	return nil
}

func (s *Store) ensureDeletedOnProp(messageID int64) error {
	msg, err := s.OpenMessage(messageID)
	if err != nil {
		return err
	}
	if !sysTimeProp(msg.Props, mapi.PrDeletedOn).IsZero() {
		return nil
	}
	return s.SetMessageProperties(messageID, mapi.PropertyValues{
		{Tag: mapi.PrDeletedOn, Value: mapi.UnixToNTTime(time.Now())},
	})
}

// ListHeldItems returns preserved deleted messages (is_deleted IN (1, 2)),
// newest deleted-or-created first, capped by limit (default 500, max 5000).
func (s *Store) ListHeldItems(limit int) (out []HeldItem, err error) {
	if limit <= 0 {
		limit = defaultHeldListLimit
	}
	if limit > maxHeldListLimit {
		limit = maxHeldListLimit
	}
	rows, err := s.objdb.Query(
		`SELECT message_id, parent_fid, is_deleted, message_size
		   FROM messages
		  WHERE is_deleted IN (?, ?)
		  ORDER BY message_id DESC
		  LIMIT ?`,
		DeletedStateRecoverable, DeletedStatePurgedHeld, limit)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)

	type rawHeldRow struct {
		id, folderID, size int64
		state              int
	}
	var raw []rawHeldRow
	for rows.Next() {
		var r rawHeldRow
		if scanErr := rows.Scan(&r.id, &r.folderID, &r.state, &r.size); scanErr != nil {
			return nil, scanErr
		}
		raw = append(raw, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	out = make([]HeldItem, 0, len(raw))
	for i := range raw {
		msg, openErr := s.OpenMessage(raw[i].id)
		if openErr != nil {
			return nil, openErr
		}
		out = append(out, HeldItem{
			MessageID:    raw[i].id,
			FolderID:     raw[i].folderID,
			State:        raw[i].state,
			Subject:      projectSubject(msg.Props),
			Sender:       projectSender(msg.Props),
			DeliveryTime: deliveryTime(msg.Props),
			DeletedAt:    sysTimeProp(msg.Props, mapi.PrDeletedOn),
			Size:         raw[i].size,
		})
	}
	return out, nil
}

// ExportHeldItem exports the raw RFC 5322 bytes of a preserved deleted message
// (is_deleted IN (1, 2)) for compliance eDiscovery.
func (s *Store) ExportHeldItem(messageID int64) ([]byte, error) {
	var isDeleted int
	err := s.objdb.QueryRow(
		`SELECT is_deleted FROM messages WHERE message_id=?`, messageID).Scan(&isDeleted)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if isDeleted != DeletedStateRecoverable && isDeleted != DeletedStatePurgedHeld {
		return nil, ErrNotFound
	}
	msg, err := s.OpenMessage(messageID)
	if err != nil {
		return nil, err
	}
	return oxcmail.Export(msg, s.ExportOptions())
}
