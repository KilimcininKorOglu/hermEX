package objectstore

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

// JMAPShareNotification holds one RFC 9670 section 3 ShareNotification record.
type JMAPShareNotification struct {
	ID              string
	CreatedAt       int64
	ChangedByName   string
	ChangedByEmail  string
	ChangedByPID    string
	ObjectType      string
	ObjectAccountID string
	ObjectID        string
	OldRightsJSON   string
	NewRightsJSON   string
	Name            string
	ChangeSeq       int64
}

// CreateJMAPShareNotification inserts one RFC 9670 ShareNotification row and
// advances the ShareNotification JMAP state log.
func (s *Store) CreateJMAPShareNotification(n JMAPShareNotification) (res JMAPShareNotification, err error) {
	if n.ID == "" || n.ObjectType == "" || n.ObjectAccountID == "" || n.ObjectID == "" {
		return JMAPShareNotification{}, errors.New("objectstore: share notification requires id, objectType, objectAccountId, and objectId")
	}
	if n.CreatedAt == 0 {
		n.CreatedAt = time.Now().Unix()
	}
	n.OldRightsJSON = nonNullJSON(n.OldRightsJSON)
	n.NewRightsJSON = nonNullJSON(n.NewRightsJSON)
	tx, err := s.objdb.Begin()
	if err != nil {
		return JMAPShareNotification{}, err
	}
	defer rollbackTx(tx, &err)
	seq, err := appendJMAPStateTx(tx, "ShareNotification", n.ID, "create")
	if err != nil {
		return JMAPShareNotification{}, err
	}
	n.ChangeSeq = seq
	if _, err := tx.Exec(
		`INSERT INTO jmap_share_notifications
		   (id, created_at, changed_by_name, changed_by_email, changed_by_pid,
		    object_type, object_account_id, object_id, old_rights_json, new_rights_json, name, change_seq)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		n.ID, n.CreatedAt, n.ChangedByName, n.ChangedByEmail, n.ChangedByPID,
		n.ObjectType, n.ObjectAccountID, n.ObjectID, n.OldRightsJSON, n.NewRightsJSON, n.Name, seq,
	); err != nil {
		return JMAPShareNotification{}, err
	}
	if err := tx.Commit(); err != nil {
		return JMAPShareNotification{}, err
	}
	s.publishChange("jmap", uint64(max(seq, 0)), "ShareNotification")
	return n, nil
}

func nonNullJSON(s string) string {
	if strings.TrimSpace(s) == "" {
		return "null"
	}
	return s
}

// ListJMAPShareNotifications returns all stored share notifications newest first.
func (s *Store) ListJMAPShareNotifications() (out []JMAPShareNotification, err error) {
	rows, err := s.objdb.Query(
		`SELECT id, created_at, changed_by_name, changed_by_email, changed_by_pid,
		        object_type, object_account_id, object_id, old_rights_json, new_rights_json, name, change_seq
		   FROM jmap_share_notifications ORDER BY created_at DESC, id ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		item, scanErr := scanShareNotifRow(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// GetJMAPShareNotification returns one share notification by id.
func (s *Store) GetJMAPShareNotification(id string) (JMAPShareNotification, error) {
	row := s.objdb.QueryRow(
		`SELECT id, created_at, changed_by_name, changed_by_email, changed_by_pid,
		        object_type, object_account_id, object_id, old_rights_json, new_rights_json, name, change_seq
		   FROM jmap_share_notifications WHERE id = ?`, id,
	)
	item, err := scanShareNotifRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return JMAPShareNotification{}, ErrNotFound
	}
	return item, err
}

// DeleteJMAPShareNotification deletes one share notification and advances the state log.
func (s *Store) DeleteJMAPShareNotification(id string) (err error) {
	tx, err := s.objdb.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	var one int
	if err := tx.QueryRow(`SELECT 1 FROM jmap_share_notifications WHERE id = ?`, id).Scan(&one); errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	seq, err := appendJMAPStateTx(tx, "ShareNotification", id, "destroy")
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM jmap_share_notifications WHERE id = ?`, id); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.publishChange("jmap", uint64(max(seq, 0)), "ShareNotification")
	return nil
}

func scanShareNotifRow(s interface {
	Scan(dest ...any) error
}) (JMAPShareNotification, error) {
	var item JMAPShareNotification
	if err := s.Scan(
		&item.ID, &item.CreatedAt, &item.ChangedByName, &item.ChangedByEmail, &item.ChangedByPID,
		&item.ObjectType, &item.ObjectAccountID, &item.ObjectID, &item.OldRightsJSON, &item.NewRightsJSON,
		&item.Name, &item.ChangeSeq,
	); err != nil {
		return JMAPShareNotification{}, err
	}
	return item, nil
}
