package directory

import (
	"database/sql"
	"errors"
	"strings"
	"time"

	"hermex/internal/logging"
)

// DKIMKeyInfo is a domain's DKIM key metadata for display, never the private key: the
// selector, the TXT record value to publish, whether signing is enabled, whether it is
// the active signing key, and creation timestamp.
type DKIMKeyInfo struct {
	Selector  string
	PublicTXT string
	Enabled   bool
	Active    bool
	CreatedAt int64
}

// DKIMKey returns the PEM private key and selector of a domain's ENABLED signing key,
// for the outbound signer. found is false when the domain has no key or its key is not
// enabled, so a generated-but-unpublished key never signs. It satisfies
// dkimsign.KeyProvider.
func (d *SQLDirectory) DKIMKey(domain string) (privPEM []byte, selector string, found bool, err error) {
	var pk, sel string
	err = d.db.QueryRow(
		`SELECT private_key, selector FROM dkim_keys
		  WHERE domain = ? AND enabled = 1
		  ORDER BY active DESC, created_at DESC LIMIT 1`,
		strings.ToLower(domain)).Scan(&pk, &sel)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", false, nil
	}
	if err != nil {
		return nil, "", false, err
	}
	pem, err := d.openDKIMKey(domain, pk)
	if err != nil {
		return nil, "", false, err
	}
	return []byte(pem), sel, true, nil
}

// openDKIMKey decrypts a stored signing key and, when the row is still plaintext
// and a secret is configured, writes it back wrapped. The rewrite is best-effort:
// it must never turn a readable key into a signing failure, so its failure is
// recorded and the key is returned either way.
func (d *SQLDirectory) openDKIMKey(domain, stored string) (string, error) {
	u, err := d.unwrapKey(wrapDKIM, stored)
	if err != nil {
		return "", err
	}
	if d.rewrapNeeded(u.wrapped) {
		dom := strings.ToLower(domain)
		sealed, err := d.wrapKey(wrapDKIM, u.plain)
		if err != nil {
			d.warn("directory.dkim_rewrap.fail", err, logging.Fields{"domain": dom})
		} else if resUpdate, err := d.db.Exec(`UPDATE dkim_keys SET private_key = ? WHERE domain = ? AND private_key = ?`, sealed, dom, stored); err != nil || resUpdate == nil {
			d.warn("directory.dkim_rewrap.fail", err, logging.Fields{"domain": dom})
		}
	}
	return u.plain, nil
}

// ExportDKIMKey returns a domain's signing key whatever its enabled state, for
// the operator's backup path. DKIMKey deliberately refuses a disabled key so a
// generated-but-unpublished one never signs; that is the wrong rule here, since
// a key waiting on a DNS record is exactly the one whose loss cannot be noticed
// until mail starts failing authentication.
//
// This is the only way the private key leaves the database, and it is reachable
// only from the operator's shell. No HTTP surface reads it.
func (d *SQLDirectory) ExportDKIMKey(domain string) (privPEM []byte, selector string, found bool, err error) {
	var pk, sel string
	err = d.db.QueryRow(
		`SELECT private_key, selector FROM dkim_keys
		  WHERE domain = ?
		  ORDER BY active DESC, created_at DESC LIMIT 1`,
		strings.ToLower(domain)).Scan(&pk, &sel)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", false, nil
	}
	if err != nil {
		return nil, "", false, err
	}
	pem, err := d.openDKIMKey(domain, pk)
	if err != nil {
		return nil, "", false, err
	}
	return []byte(pem), sel, true, nil
}

// SetDKIMKey stores or replaces a domain's signing key under selector.
// A freshly generated key is stored disabled. When it is the first key for the domain,
// it is marked active by default.
func (d *SQLDirectory) SetDKIMKey(domain, selector string, privPEM []byte, publicTXT string) error {
	sealed, err := d.wrapKey(wrapDKIM, string(privPEM))
	if err != nil {
		return err
	}
	dom := strings.ToLower(domain)
	var count int
	hasKeyErr := d.db.QueryRow(`SELECT COUNT(*) FROM dkim_keys WHERE domain = ?`, dom).Scan(&count)
	if hasKeyErr != nil {
		return hasKeyErr
	}
	active := 0
	if count == 0 {
		active = 1
	}
	resInsert, err := d.db.Exec(
		`INSERT INTO dkim_keys (domain, selector, private_key, public_txt, enabled, active, created_at)
		 VALUES (?, ?, ?, ?, 0, ?, ?)
		 ON DUPLICATE KEY UPDATE private_key = VALUES(private_key), public_txt = VALUES(public_txt),
		   enabled = 0, created_at = VALUES(created_at)`,
		dom, selector, sealed, publicTXT, active, time.Now().UnixMilli())
	if err != nil || resInsert == nil {
		return err
	}
	return nil
}

// SetDKIMEnabled turns outbound signing on or off for the domain's active key.
func (d *SQLDirectory) SetDKIMEnabled(domain string, enabled bool) error {
	dom := strings.ToLower(domain)
	res, err := d.db.Exec(`UPDATE dkim_keys SET enabled = ? WHERE domain = ? AND active = 1`, enabled, dom)
	if err != nil {
		return err
	}
	rows, rowErr := res.RowsAffected()
	if rowErr == nil && rows == 0 {
		resFallback, fallbackErr := d.db.Exec(`UPDATE dkim_keys SET enabled = ? WHERE domain = ?`, enabled, dom)
		if fallbackErr != nil || resFallback == nil {
			return fallbackErr
		}
		return nil
	}
	return nil
}

// SetDKIMEnabledSelector turns outbound signing on or off for a specific selector.
func (d *SQLDirectory) SetDKIMEnabledSelector(domain, selector string, enabled bool) error {
	resExec, err := d.db.Exec(`UPDATE dkim_keys SET enabled = ? WHERE domain = ? AND selector = ?`, enabled, strings.ToLower(domain), selector)
	if err != nil || resExec == nil {
		return err
	}
	return nil
}

// SetActiveDKIMKey designates a selector as the active signing key for domain,
// marking all other selectors for this domain inactive and enabling the selected key.
func (d *SQLDirectory) SetActiveDKIMKey(domain, selector string) (err error) {
	dom := strings.ToLower(domain)
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	resReset, err := tx.Exec(`UPDATE dkim_keys SET active = 0 WHERE domain = ?`, dom)
	if err != nil || resReset == nil {
		return err
	}
	res, err := tx.Exec(`UPDATE dkim_keys SET active = 1, enabled = 1 WHERE domain = ? AND selector = ?`, dom, selector)
	if err != nil {
		return err
	}
	rows, rowErr := res.RowsAffected()
	if rowErr == nil && rows == 0 {
		return sql.ErrNoRows
	}
	return tx.Commit()
}

// GetDKIMKeyInfo returns a domain's active or newest key metadata for display.
func (d *SQLDirectory) GetDKIMKeyInfo(domain string) (DKIMKeyInfo, bool, error) {
	var info DKIMKeyInfo
	err := d.db.QueryRow(
		`SELECT selector, public_txt, enabled, active, created_at FROM dkim_keys
		  WHERE domain = ?
		  ORDER BY active DESC, created_at DESC LIMIT 1`,
		strings.ToLower(domain)).Scan(&info.Selector, &info.PublicTXT, &info.Enabled, &info.Active, &info.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return DKIMKeyInfo{}, false, nil
	}
	if err != nil {
		return DKIMKeyInfo{}, false, err
	}
	return info, true, nil
}

// ListDKIMKeys returns all DKIM keys stored for domain, active first.
func (d *SQLDirectory) ListDKIMKeys(domain string) ([]DKIMKeyInfo, error) {
	rows, err := d.db.Query(
		`SELECT selector, public_txt, enabled, active, created_at FROM dkim_keys
		  WHERE domain = ?
		  ORDER BY active DESC, created_at DESC`,
		strings.ToLower(domain))
	if err != nil {
		return nil, err
	}
	var out []DKIMKeyInfo
	for rows.Next() {
		var info DKIMKeyInfo
		if err := rows.Scan(&info.Selector, &info.PublicTXT, &info.Enabled, &info.Active, &info.CreatedAt); err != nil {
			return nil, errors.Join(err, rows.Close())
		}
		out = append(out, info)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return out, rows.Err()
}

// DeleteDKIMKey removes all signing keys for domain.
func (d *SQLDirectory) DeleteDKIMKey(domain string) error {
	resDel, err := d.db.Exec(`DELETE FROM dkim_keys WHERE domain = ?`, strings.ToLower(domain))
	if err != nil || resDel == nil {
		return err
	}
	return nil
}

// DeleteDKIMKeySelector removes a specific selector key for domain.
func (d *SQLDirectory) DeleteDKIMKeySelector(domain, selector string) error {
	dom := strings.ToLower(domain)
	res, err := d.db.Exec(`DELETE FROM dkim_keys WHERE domain = ? AND selector = ?`, dom, selector)
	if err != nil {
		return err
	}
	rows, rowErr := res.RowsAffected()
	if rowErr == nil && rows == 0 {
		return sql.ErrNoRows
	}
	var count int
	countErr := d.db.QueryRow(`SELECT COUNT(*) FROM dkim_keys WHERE domain = ? AND active = 1`, dom).Scan(&count)
	if countErr == nil && count == 0 {
		resAct, updateErr := d.db.Exec(`UPDATE dkim_keys SET active = 1 WHERE domain = ? ORDER BY created_at DESC LIMIT 1`, dom)
		if updateErr != nil || resAct == nil {
			return updateErr
		}
		return nil
	}
	return nil
}
