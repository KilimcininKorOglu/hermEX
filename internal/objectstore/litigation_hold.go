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
	DeletedStateLive          = 0
	DeletedStateRecoverable   = 1
	DeletedStatePurgedHeld    = 2
	DeletedStateVersion       = 3
	DeletedStateDiscoveryHold = 4
)

const (
	defaultHeldListLimit = 500
	maxHeldListLimit     = 5000
)

// HeldItem describes one preserved item visible to eDiscovery / Admin inspection
// (covering Deletions=1, Purges=2, Copy-on-Write Versions=3, and DiscoveryHolds=4).
type HeldItem struct {
	MessageID    int64     `json:"message_id"`
	FolderID     int64     `json:"folder_id"`
	State        int       `json:"state"`
	VersionOf    int64     `json:"version_of,omitempty"`
	Subject      string    `json:"subject"`
	Sender       string    `json:"sender"`
	DeliveryTime time.Time `json:"delivery_time"`
	DeletedAt    time.Time `json:"deleted_at"`
	Size         int64     `json:"size"`
}

// PurgeToHold moves a soft-deleted item (is_deleted=1) in folderID into the
// hidden Litigation Hold Purges layer (is_deleted=2).
func (s *Store) PurgeToHold(folderID, messageID int64) error {
	return s.purgeRecoverableToState(folderID, messageID, DeletedStatePurgedHeld)
}

// PurgeToDiscoveryHold moves a soft-deleted item (is_deleted=1) in folderID into
// the hidden In-Place Hold DiscoveryHolds layer (is_deleted=4).
func (s *Store) PurgeToDiscoveryHold(folderID, messageID int64) error {
	return s.purgeRecoverableToState(folderID, messageID, DeletedStateDiscoveryHold)
}

func (s *Store) purgeRecoverableToState(folderID, messageID int64, dstState int) (err error) {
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
		dstState, int64(cn), messageID); execErr != nil {
		return execErr
	}
	if err := tx.Commit(); err != nil {
		return err
	}

	return s.ensureDeletedOnProp(messageID)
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

// ListHeldItems returns preserved items (Deletions=1, Purges=2, Versions=3,
// DiscoveryHolds=4), newest first, capped by limit (default 500, max 5000).
func (s *Store) ListHeldItems(limit int) (out []HeldItem, err error) {
	return s.listByDeletedStates([]int{
		DeletedStateRecoverable, DeletedStatePurgedHeld,
		DeletedStateVersion, DeletedStateDiscoveryHold,
	}, limit)
}

// ListByDeletedState returns items whose is_deleted matches state exactly
// (used by EWS Recoverable Items Deletions/Versions/Purges/DiscoveryHolds views).
func (s *Store) ListByDeletedState(state, limit int) ([]HeldItem, error) {
	return s.listByDeletedStates([]int{state}, limit)
}

type rawHeldRow struct {
	id, folderID, size int64
	state              int
}

func (s *Store) listByDeletedStates(states []int, limit int) (out []HeldItem, err error) {
	if len(states) == 0 {
		return nil, nil
	}
	raw, err := s.scanRawHeldRows(states, limit)
	if err != nil {
		return nil, err
	}
	verOrig, vErr := s.versionOriginMap()
	if vErr != nil {
		return nil, vErr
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
			VersionOf:    verOrig[raw[i].id],
			Subject:      projectSubject(msg.Props),
			Sender:       projectSender(msg.Props),
			DeliveryTime: deliveryTime(msg.Props),
			DeletedAt:    sysTimeProp(msg.Props, mapi.PrDeletedOn),
			Size:         raw[i].size,
		})
	}
	return out, nil
}

func (s *Store) scanRawHeldRows(states []int, limit int) (raw []rawHeldRow, err error) {
	if limit <= 0 {
		limit = defaultHeldListLimit
	}
	if limit > maxHeldListLimit {
		limit = maxHeldListLimit
	}
	args := make([]any, 0, len(states)+1)
	for _, st := range states {
		args = append(args, st)
	}
	args = append(args, limit)
	rows, err := s.objdb.Query(
		// #nosec G202 -- static SQL clause assembly; values are parameterized
		`SELECT message_id, parent_fid, is_deleted, message_size
		   FROM messages
		  WHERE is_deleted IN (`+placeholders(len(states))+`)
		  ORDER BY message_id DESC
		  LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var r rawHeldRow
		if scanErr := rows.Scan(&r.id, &r.folderID, &r.state, &r.size); scanErr != nil {
			return nil, scanErr
		}
		raw = append(raw, r)
	}
	return raw, rows.Err()
}

// ExportHeldItem exports the raw RFC 5322 bytes of a preserved item
// (is_deleted IN (1, 2, 3, 4)) for compliance eDiscovery.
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
	switch isDeleted {
	case DeletedStateRecoverable, DeletedStatePurgedHeld, DeletedStateVersion, DeletedStateDiscoveryHold:
	default:
		return nil, ErrNotFound
	}
	msg, err := s.OpenMessage(messageID)
	if err != nil {
		return nil, err
	}
	return oxcmail.Export(msg, s.ExportOptions())
}
