package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"hermex/internal/dkimsign"
	"hermex/internal/logging"
)

// DKIM signing modes stored in dkim_rotation_policies.signing_mode.
const (
	DKIMSigningModeSingle = "single"
	DKIMSigningModeDual   = "dual"
	DKIMKeyTypeDual       = "dual"
)

// DKIMKeyInfo is a domain's DKIM key metadata for display, never the private key: the
// selector, the TXT record value to publish, whether signing is enabled, whether it is
// the active signing key, lifecycle status, and rotation timestamps.
type DKIMKeyInfo struct {
	Selector      string
	PublicTXT     string
	Enabled       bool
	Active        bool
	Status        string
	KeyType       string
	DNSPublished  bool
	DNSVerifiedAt int64
	ActivatedAt   int64
	RetireAfter   int64
	RetiredAt     int64
	CreatedAt     int64
}

const dkimInfoColumns = `selector, public_txt, enabled, active, status, key_type, dns_published, dns_verified_at, activated_at, retire_after, retired_at, created_at`

func scanDKIMKeyInfo(scan func(...any) error) (DKIMKeyInfo, error) {
	var info DKIMKeyInfo
	err := scan(
		&info.Selector, &info.PublicTXT, &info.Enabled, &info.Active,
		&info.Status, &info.KeyType, &info.DNSPublished,
		&info.DNSVerifiedAt, &info.ActivatedAt, &info.RetireAfter, &info.RetiredAt,
		&info.CreatedAt,
	)
	return info, err
}

func inferDKIMKeyType(publicTXT string) string {
	if strings.Contains(strings.ToLower(publicTXT), "k=ed25519") {
		return "ed25519"
	}
	return "rsa"
}

// DKIMKey returns the PEM private key and selector of a domain's ENABLED signing key,
// for single-key callers. When dual signing has both RSA and Ed25519 active, RSA is
// preferred. It satisfies dkimsign.KeyProvider.
func (d *SQLDirectory) DKIMKey(domain string) (privPEM []byte, selector string, found bool, err error) {
	var pk, sel string
	err = d.db.QueryRow(
		`SELECT private_key, selector FROM dkim_keys
		  WHERE domain = ? AND enabled = 1 AND status = 'active' AND private_key <> ''
		  ORDER BY active DESC, CASE WHEN key_type = 'rsa' THEN 0 ELSE 1 END, created_at DESC LIMIT 1`,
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

// DKIMKeys returns all enabled active signing keys for domain, satisfying
// dkimsign.MultiKeyProvider. In single mode at most one key is returned; in dual
// mode up to one Ed25519 key and one RSA key are returned (Ed25519 first per RFC 8463).
func (d *SQLDirectory) DKIMKeys(domain string) ([]dkimsign.SigningKeyMaterial, error) {
	dom := strings.ToLower(strings.TrimSpace(domain))
	dual, err := d.isDualDKIMSigning(dom)
	if err != nil {
		return nil, err
	}
	if !dual {
		privPEM, sel, found, kErr := d.DKIMKey(dom)
		if kErr != nil || !found {
			return nil, kErr
		}
		return []dkimsign.SigningKeyMaterial{{PrivPEM: privPEM, Selector: sel, KeyType: d.dkimKeyTypeOf(dom, sel)}}, nil
	}
	return d.loadDualDKIMKeys(dom)
}

func (d *SQLDirectory) dkimKeyTypeOf(dom, selector string) string {
	var kt, pub string
	if err := d.db.QueryRow(`SELECT key_type, public_txt FROM dkim_keys WHERE domain = ? AND selector = ?`, dom, selector).Scan(&kt, &pub); err != nil {
		return ""
	}
	return normalizeStoredDKIMKeyType(kt, pub)
}

func normalizeStoredDKIMKeyType(kt, pub string) string {
	v := strings.ToLower(strings.TrimSpace(kt))
	if v == dkimsign.KeyRSA || v == dkimsign.KeyEd25519 {
		return v
	}
	return inferDKIMKeyType(pub)
}

func (d *SQLDirectory) loadDualDKIMKeys(dom string) (out []dkimsign.SigningKeyMaterial, err error) {
	rows, err := d.db.Query(
		`SELECT private_key, selector, key_type, public_txt FROM dkim_keys
		  WHERE domain = ? AND enabled = 1 AND status = 'active' AND private_key <> ''
		  ORDER BY CASE WHEN key_type = 'ed25519' THEN 0 ELSE 1 END, active DESC, created_at DESC`,
		dom)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	return d.collectDualDKIMRows(dom, rows)
}

func (d *SQLDirectory) collectDualDKIMRows(dom string, rows *sql.Rows) ([]dkimsign.SigningKeyMaterial, error) {
	seen := map[string]bool{}
	var out []dkimsign.SigningKeyMaterial
	var firstOpenErr error
	for rows.Next() {
		var pk, sel, kt, pub string
		if sErr := rows.Scan(&pk, &sel, &kt, &pub); sErr != nil {
			return nil, sErr
		}
		normType := normalizeStoredDKIMKeyType(kt, pub)
		if seen[normType] {
			continue
		}
		seen[normType] = true
		pemStr, oErr := d.openDKIMKey(dom, pk)
		if oErr != nil {
			d.warn("directory.dkim_open.fail", oErr, logging.Fields{"domain": dom, "selector": sel})
			if firstOpenErr == nil {
				firstOpenErr = oErr
			}
			continue
		}
		out = append(out, dkimsign.SigningKeyMaterial{PrivPEM: []byte(pemStr), Selector: sel, KeyType: normType})
	}
	if len(out) == 0 && firstOpenErr != nil {
		return nil, firstOpenErr
	}
	return out, rows.Err()
}

// GetDKIMSigningMode returns the effective DKIM signing mode ("single" or "dual")
// for domain. Explicit signing_mode overrides rotation key_type inheritance.
func (d *SQLDirectory) GetDKIMSigningMode(domain string) (string, error) {
	dual, err := d.isDualDKIMSigning(strings.ToLower(strings.TrimSpace(domain)))
	if err != nil {
		return "", err
	}
	if dual {
		return DKIMSigningModeDual, nil
	}
	return DKIMSigningModeSingle, nil
}

// SetDKIMSigningMode validates and persists the explicit DKIM signing mode for domain.
func (d *SQLDirectory) SetDKIMSigningMode(domain, mode string) error {
	dom := strings.ToLower(strings.TrimSpace(domain))
	if err := ValidateDomain(dom); err != nil {
		return err
	}
	norm, err := validateDKIMSigningMode(mode)
	if err != nil || norm == "" {
		return fmt.Errorf("directory: invalid dkim signing_mode %q", mode)
	}
	_, err = d.db.Exec(
		`INSERT INTO dkim_rotation_policies (domain, signing_mode, updated_at)
		 VALUES (?, ?, ?)
		 ON DUPLICATE KEY UPDATE signing_mode = VALUES(signing_mode), updated_at = VALUES(updated_at)`,
		dom, norm, time.Now().UnixMilli(),
	)
	return err
}

func (d *SQLDirectory) isDualDKIMSigning(dom string) (bool, error) {
	eff, err := d.EffectiveDKIMRotationPolicy(dom)
	if err != nil {
		return false, err
	}
	return eff.SigningMode == DKIMSigningModeDual, nil
}

func isDualDKIMModeTx(tx *sql.Tx, dom string) (bool, error) {
	var polMode, polKeyType sql.NullString
	err := tx.QueryRow(`SELECT signing_mode, key_type FROM dkim_rotation_policies WHERE domain = ?`, dom).Scan(&polMode, &polKeyType)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if m := strings.ToLower(strings.TrimSpace(polMode.String)); m != "" {
		return m == DKIMSigningModeDual, nil
	}
	if kt := strings.ToLower(strings.TrimSpace(polKeyType.String)); kt != "" {
		return kt == DKIMKeyTypeDual, nil
	}
	var defKeyType sql.NullString
	err = tx.QueryRow(`SELECT key_type FROM dkim_rotation_defaults WHERE id = 1`).Scan(&defKeyType)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	return strings.ToLower(strings.TrimSpace(defKeyType.String)) == DKIMKeyTypeDual, nil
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
		  WHERE domain = ? AND private_key <> ''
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
	status := DKIMStatusPendingDNS
	nowMs := time.Now().UnixMilli()
	var activatedAt int64
	if count == 0 {
		active = 1
		status = DKIMStatusActive
		activatedAt = nowMs
	}
	keyType := inferDKIMKeyType(publicTXT)
	resInsert, err := d.db.Exec(
		`INSERT INTO dkim_keys (domain, selector, private_key, public_txt, enabled, active, status, key_type, activated_at, created_at)
		 VALUES (?, ?, ?, ?, 0, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE private_key = VALUES(private_key), public_txt = VALUES(public_txt),
		   key_type = VALUES(key_type), enabled = 0, dns_published = 0, dns_verified_at = 0,
		   status = IF(active = 1, 'active', 'pending_dns'),
		   activated_at = IF(active = 1, VALUES(created_at), 0),
		   retire_after = 0, retired_at = 0, created_at = VALUES(created_at)`,
		dom, selector, sealed, publicTXT, active, status, keyType, activatedAt, nowMs)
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

// SetActiveDKIMKey designates a selector as active for domain. In single mode all
// other selectors are deactivated; in dual mode only other selectors of the same
// key_type are deactivated so one RSA and one Ed25519 key stay active concurrently.
func (d *SQLDirectory) SetActiveDKIMKey(domain, selector string) (err error) {
	dom := strings.ToLower(strings.TrimSpace(domain))
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	keyType, err := ensureActivatableDKIMRow(tx, dom, selector)
	if err != nil {
		return err
	}
	dual, err := isDualDKIMModeTx(tx, dom)
	if err != nil {
		return err
	}
	if err := deactivateSupersededDKIM(tx, dom, selector, keyType, dual); err != nil {
		return err
	}
	nowMs := time.Now().UnixMilli()
	res, err := tx.Exec(
		`UPDATE dkim_keys SET active = 1, enabled = 1, status = 'active', activated_at = ?, retire_after = 0, retired_at = 0
		  WHERE domain = ? AND selector = ?`, nowMs, dom, selector)
	if err != nil {
		return err
	}
	rows, rowErr := res.RowsAffected()
	if rowErr == nil && rows == 0 {
		return sql.ErrNoRows
	}
	return tx.Commit()
}

func ensureActivatableDKIMRow(tx *sql.Tx, dom, selector string) (string, error) {
	var curStatus, curPriv, curType, curPub string
	err := tx.QueryRow(
		`SELECT status, private_key, key_type, public_txt FROM dkim_keys WHERE domain = ? AND selector = ? FOR UPDATE`,
		dom, selector,
	).Scan(&curStatus, &curPriv, &curType, &curPub)
	if err != nil {
		return "", err
	}
	if curStatus == DKIMStatusRetired || strings.TrimSpace(curPriv) == "" {
		return "", errors.New("directory: cannot activate a retired DKIM key")
	}
	return normalizeStoredDKIMKeyType(curType, curPub), nil
}

func deactivateSupersededDKIM(tx *sql.Tx, dom, selector, keyType string, dual bool) error {
	var (
		res sql.Result
		err error
	)
	if dual {
		res, err = tx.Exec(
			`UPDATE dkim_keys SET active = 0,
			   status = CASE WHEN status = 'active' THEN 'pending_dns' ELSE status END
			  WHERE domain = ? AND selector <> ? AND key_type = ?`, dom, selector, keyType)
	} else {
		res, err = tx.Exec(
			`UPDATE dkim_keys SET active = 0,
			   status = CASE WHEN status = 'active' THEN 'pending_dns' ELSE status END
			  WHERE domain = ? AND selector <> ?`, dom, selector)
	}
	if err != nil || res == nil {
		return err
	}
	return nil
}

// GetDKIMKeyInfo returns a domain's active or newest key metadata for display.
func (d *SQLDirectory) GetDKIMKeyInfo(domain string) (DKIMKeyInfo, bool, error) {
	row := d.db.QueryRow(
		`SELECT `+dkimInfoColumns+` FROM dkim_keys
		  WHERE domain = ? AND status IN ('active', 'pending_dns', 'retiring')
		  ORDER BY active DESC, CASE WHEN key_type = 'rsa' THEN 0 ELSE 1 END, created_at DESC LIMIT 1`,
		strings.ToLower(domain))
	info, err := scanDKIMKeyInfo(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return DKIMKeyInfo{}, false, nil
	}
	if err != nil {
		return DKIMKeyInfo{}, false, err
	}
	return info, true, nil
}

// ListDKIMKeys returns all DKIM keys stored for domain, ordered by lifecycle stage.
func (d *SQLDirectory) ListDKIMKeys(domain string) ([]DKIMKeyInfo, error) {
	rows, err := d.db.Query(
		`SELECT `+dkimInfoColumns+` FROM dkim_keys
		  WHERE domain = ?
		  ORDER BY active DESC,
		    CASE status WHEN 'active' THEN 0 WHEN 'pending_dns' THEN 1 WHEN 'retiring' THEN 2 ELSE 3 END,
		    created_at DESC`,
		strings.ToLower(domain))
	if err != nil {
		return nil, err
	}
	var out []DKIMKeyInfo
	for rows.Next() {
		info, sErr := scanDKIMKeyInfo(rows.Scan)
		if sErr != nil {
			return nil, errors.Join(sErr, rows.Close())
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
