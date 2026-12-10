package objectstore

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"
)

// maxSieveDuplicateEntries bounds per-mailbox RFC 7352 duplicate tracking rows.
const maxSieveDuplicateEntries = 10000

// SieveDuplicateRecord describes one RFC 7352 duplicate entry to commit after
// successful Sieve script evaluation.
type SieveDuplicateRecord struct {
	Handle       string
	UniqueID     string
	ExpiresAt    time.Time
	RefreshOnHit bool
}

// HashSieveDuplicate computes the privacy-preserving storage key for a
// case-sensitive RFC 7352 (handle, uniqueid) pair.
func HashSieveDuplicate(handle, uniqueID string) string {
	sum := sha256.Sum256([]byte(handle + "\x00" + uniqueID))
	return hex.EncodeToString(sum[:])
}

// IsSieveDuplicate reports whether (handle, uniqueID) has an unexpired entry at now.
func (s *Store) IsSieveDuplicate(handle, uniqueID string, now time.Time) (bool, error) {
	if s == nil || s.objdb == nil {
		return false, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	key := HashSieveDuplicate(handle, uniqueID)
	var expiresAt int64
	err := s.objdb.QueryRow(
		`SELECT expires_at FROM sieve_duplicates WHERE hash = ?`, key,
	).Scan(&expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return expiresAt > now.Unix(), nil
}

// RecordSieveDuplicates persists committed RFC 7352 duplicate entries atomically,
// pruning expired rows and capping total retained rows to maxSieveDuplicateEntries.
func (s *Store) RecordSieveDuplicates(recs []SieveDuplicateRecord, now time.Time) (err error) {
	if s == nil || s.objdb == nil || len(recs) == 0 {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	tx, err := s.objdb.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)

	nowUnix := now.Unix()
	if _, err := tx.Exec(`DELETE FROM sieve_duplicates WHERE expires_at <= ?`, nowUnix); err != nil {
		return err
	}
	for _, r := range recs {
		if err := upsertDuplicateTx(tx, r, nowUnix); err != nil {
			return err
		}
	}
	if err := pruneDuplicateOverflowTx(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func upsertDuplicateTx(tx *sql.Tx, r SieveDuplicateRecord, nowUnix int64) error {
	exp := r.ExpiresAt.Unix()
	if exp <= nowUnix {
		return nil
	}
	key := HashSieveDuplicate(r.Handle, r.UniqueID)
	if r.RefreshOnHit {
		_, err := tx.Exec(
			`INSERT INTO sieve_duplicates (hash, created_at, expires_at) VALUES (?, ?, ?)
			 ON CONFLICT(hash) DO UPDATE SET expires_at = excluded.expires_at`,
			key, nowUnix, exp,
		)
		return err
	}
	var existingExp int64
	err := tx.QueryRow(`SELECT expires_at FROM sieve_duplicates WHERE hash = ?`, key).Scan(&existingExp)
	if err == nil && existingExp > nowUnix {
		return nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	_, err = tx.Exec(
		`INSERT INTO sieve_duplicates (hash, created_at, expires_at) VALUES (?, ?, ?)
		 ON CONFLICT(hash) DO UPDATE SET created_at = excluded.created_at, expires_at = excluded.expires_at`,
		key, nowUnix, exp,
	)
	return err
}

func pruneDuplicateOverflowTx(tx *sql.Tx) error {
	var total int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM sieve_duplicates`).Scan(&total); err != nil {
		return err
	}
	excess := total - maxSieveDuplicateEntries
	if excess <= 0 {
		return nil
	}
	_, err := tx.Exec(
		`DELETE FROM sieve_duplicates WHERE hash IN (
			SELECT hash FROM sieve_duplicates ORDER BY created_at ASC, hash ASC LIMIT ?
		)`,
		excess,
	)
	return err
}
