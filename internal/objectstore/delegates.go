package objectstore

import (
	"database/sql"
	"encoding/json"
	"fmt"

	"hermex/internal/mapi"
)

// GetDelegates returns the mailbox's public-delegate list, the SMTP addresses
// permitted to act for this mailbox, or nil when none have been set. The list
// lives as a single store-root property (PrAbDelegates), the same "everything is
// a property" shape the out-of-office and ActiveSync stores use, mirroring the
// reference's per-mailbox delegate storage.
func (s *Store) GetDelegates() ([]string, error) {
	props, err := s.GetStoreProperties(mapi.PrAbDelegates)
	if err != nil {
		return nil, err
	}
	v, ok := props.Get(mapi.PrAbDelegates)
	if !ok {
		return nil, nil
	}
	raw, ok := v.(string)
	if !ok || raw == "" {
		return nil, nil
	}
	var list []string
	if err := json.Unmarshal([]byte(raw), &list); err != nil {
		return nil, err
	}
	return list, nil
}

// UpdateDelegates applies update to the public-delegate list inside one write
// transaction, so an edit made through another protocol (EWS AddDelegate, the
// Outlook address book, webmail) between this read and this write is not erased.
// update must not touch the store; see updateStoreString.
func (s *Store) UpdateDelegates(update func(list []string) []string) error {
	return s.updateJSONList(mapi.PrAbDelegates, update)
}

// UpdatePublicDelegates applies update to both the public-delegate list
// (PrAbDelegates) and the send-on-behalf list (PrAbSendOnBehalf) inside one write
// transaction, keeping NSPI ModLinkAtt send-on-behalf and shared store-open grants
// consistent without erasing concurrent edits to either list.
func (s *Store) UpdatePublicDelegates(update func(list []string) []string) (err error) {
	tx, err := s.objdb.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	if err := s.txUpdateJSONList(tx, mapi.PrAbDelegates, update); err != nil {
		return err
	}
	if err := s.txUpdateJSONList(tx, mapi.PrAbSendOnBehalf, update); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) txUpdateJSONList(tx *sql.Tx, tag mapi.PropTag, update func(list []string) []string) error {
	if isCIDProp(tag) {
		return fmt.Errorf("objectstore: %s is stored outside the property table", tag)
	}
	raw, err := s.txStoreString(tx, tag)
	if err != nil {
		return err
	}
	var list []string
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &list); err != nil {
			return err
		}
	}
	next, err := json.Marshal(update(list))
	if err != nil {
		return err
	}
	enc, err := s.storedPropval(tag, string(next))
	if err != nil {
		return fmt.Errorf("objectstore: encode %s: %w", tag, err)
	}
	res, err := tx.Exec(
		`INSERT INTO store_properties (proptag, propval) VALUES (?, ?)
		 ON CONFLICT(proptag) DO UPDATE SET propval = excluded.propval`,
		int64(uint32(tag)), enc)
	if err != nil {
		return err
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if rows < 1 {
		return fmt.Errorf("objectstore: updating %s affected %d rows", tag, rows)
	}
	return nil
}

// UpdateSendAs applies update to the send-as list inside one write transaction,
// like UpdateDelegates.
func (s *Store) UpdateSendAs(update func(list []string) []string) error {
	return s.updateJSONList(mapi.PrAbSendAs, update)
}

// UpdateSendOnBehalf applies update to the send-on-behalf list inside one write
// transaction, like UpdateDelegates.
func (s *Store) UpdateSendOnBehalf(update func(list []string) []string) error {
	return s.updateJSONList(mapi.PrAbSendOnBehalf, update)
}

// updateJSONList applies update to a store-root address list held as a JSON
// array string, reading and writing it in one transaction.
func (s *Store) updateJSONList(tag mapi.PropTag, update func(list []string) []string) error {
	return s.updateStoreString(tag, func(raw string) (string, bool, error) {
		var list []string
		if raw != "" {
			if err := json.Unmarshal([]byte(raw), &list); err != nil {
				return "", false, err
			}
		}
		next, err := json.Marshal(update(list))
		if err != nil {
			return "", false, err
		}
		return string(next), true, nil
	})
}

// SetDelegates replaces the mailbox's public-delegate list with the given SMTP
// addresses. An empty list clears it (a later read returns no delegates).
func (s *Store) SetDelegates(list []string) error {
	raw, err := json.Marshal(list)
	if err != nil {
		return err
	}
	return s.SetStoreProperties(mapi.PropertyValues{
		{Tag: mapi.PrAbDelegates, Value: string(raw)},
	})
}
