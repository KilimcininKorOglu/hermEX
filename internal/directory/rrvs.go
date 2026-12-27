package directory

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

// LookupAddressValidSince returns the RFC 7293 continuous-ownership timestamp
// (Unix seconds, 0 when unknown) for an active alias or mailbox address.
func (d *SQLDirectory) LookupAddressValidSince(addr string) (validSince int64, isAlias bool, found bool, err error) {
	low := strings.ToLower(strings.TrimSpace(addr))
	if low == "" {
		return 0, false, false, nil
	}
	now := time.Now().Unix()
	err = d.db.QueryRow(
		`SELECT valid_since FROM aliases
		  WHERE aliasname = ? AND (expires_at = 0 OR expires_at > ?)`,
		low, now,
	).Scan(&validSince)
	if err == nil {
		return validSince, true, true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, false, false, err
	}
	err = d.db.QueryRow(`SELECT valid_since FROM users WHERE username = ?`, low).Scan(&validSince)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, false, nil
	}
	if err != nil {
		return 0, false, false, err
	}
	return validSince, false, true, nil
}
