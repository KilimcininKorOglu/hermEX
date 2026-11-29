package relay

import (
	"database/sql"
	"errors"
	"time"
)

// GetMTASTSCache looks up the persisted MTA-STS policy body and expiry time for domain.
func (sp *Spool) GetMTASTSCache(domain string) (body string, expires time.Time, found bool, err error) {
	var expSec int64
	row := sp.db.QueryRow(`SELECT body, expires FROM mtasts_cache WHERE domain = ?`, domain)
	err = row.Scan(&body, &expSec)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", time.Time{}, false, nil
		}
		return "", time.Time{}, false, err
	}
	return body, time.Unix(expSec, 0), true, nil
}

// SetMTASTSCache writes or updates the cached MTA-STS policy for domain.
func (sp *Spool) SetMTASTSCache(domain, body string, expires time.Time) error {
	stmt := `INSERT INTO mtasts_cache (domain, body, expires) VALUES (?, ?, ?)
		ON CONFLICT(domain) DO UPDATE SET body = excluded.body, expires = excluded.expires`
	res, err := sp.db.Exec(stmt, domain, body, expires.Unix())
	if err != nil {
		return err
	}
	rowsAffected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if rowsAffected == 0 {
		return nil
	}
	return nil
}
