package directory

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"hermex/internal/webauthn"
)

// MaxWebAuthnCredentials bounds how many passkeys or security keys one account
// may hold.
const MaxWebAuthnCredentials = 20

var (
	// ErrTooManyWebAuthnCredentials reports that the account reached MaxWebAuthnCredentials.
	ErrTooManyWebAuthnCredentials = errors.New("directory: too many WebAuthn credentials")
	// ErrDuplicateWebAuthnCredential reports a credential ID that is already registered.
	ErrDuplicateWebAuthnCredential = errors.New("directory: duplicate WebAuthn credential")
	// ErrWebAuthnSignCount reports a signature counter regression during usage update.
	ErrWebAuthnSignCount = errors.New("directory: WebAuthn signature counter did not advance")
)

// WebAuthnCredential describes one stored FIDO2 credential.
type WebAuthnCredential struct {
	ID             int64
	UserID         int64
	CredentialID   []byte
	PublicKey      []byte
	Alg            int64
	AAGUID         []byte
	SignCount      uint32
	Name           string
	Transports     []string
	BackupEligible bool
	BackupState    bool
	RPID           string
	CreatedAt      int64
	LastUsedAt     int64
}

// WebAuthnChallenge describes one single-use WebAuthn ceremony challenge.
type WebAuthnChallenge struct {
	ID        string
	UserID    int64
	Purpose   string
	RPID      string
	Origin    string
	Challenge string
	ExpiresAt int64
}

// WebAuthnStore is the optional directory capability for FIDO2 passkey and
// security-key storage across Webmail and Admin endpoints.
type WebAuthnStore interface {
	GetOrCreateWebAuthnHandle(user string) ([]byte, error)
	CreateWebAuthnCredential(user string, cred WebAuthnCredential) (int64, error)
	ListWebAuthnCredentials(user string) ([]WebAuthnCredential, error)
	GetWebAuthnCredentialByID(credID []byte) (cred WebAuthnCredential, username string, userID int64, handle []byte, found bool, err error)
	UpdateWebAuthnCredentialUsage(id int64, newSignCount uint32, backupState bool, now int64) (bool, error)
	RenameWebAuthnCredential(user string, id int64, name string) (bool, error)
	DeleteWebAuthnCredential(user string, id int64) (bool, error)
	HasWebAuthnCredentials(user string) (bool, error)
	CreateWebAuthnChallenge(ch WebAuthnChallenge) error
	ConsumeWebAuthnChallenge(id, purpose string, now int64) (WebAuthnChallenge, bool, error)
	ResolveActiveUserForPasskey(user string) (maildir string, mustChange bool, ok bool, err error)
	EnsureRecoveryCodes(user string, hashes []string) (created bool, err error)
	ReplaceRecoveryCodes(user string, hashes []string) error
	ClearUserSecondFactor(user string) error
}

func hashCredID(credID []byte) string {
	sum := sha256.Sum256(credID)
	return hex.EncodeToString(sum[:])
}

func normalizeCredName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return "Passkey"
	}
	return capString(name, 64)
}

// GetOrCreateWebAuthnHandle returns the user's opaque random user handle,
// creating one inside a row-locked transaction on first call.
func (d *SQLDirectory) GetOrCreateWebAuthnHandle(user string) (handle []byte, err error) {
	uid, ok, err := d.userIDFor(user)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, sql.ErrNoRows
	}
	tx, err := d.db.Begin()
	if err != nil {
		return nil, err
	}
	defer rollbackTx(tx, &err)
	err = tx.QueryRow(`SELECT handle FROM user_webauthn_handles WHERE user_id = ? FOR UPDATE`, uid).Scan(&handle)
	if err == nil {
		return handle, tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	handle, err = webauthn.NewUserHandle()
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(
		`INSERT INTO user_webauthn_handles (user_id, handle, created_at) VALUES (?, ?, ?)`,
		uid, handle, time.Now().Unix()); err != nil {
		return nil, err
	}
	return handle, tx.Commit()
}

// CreateWebAuthnCredential stores a newly registered WebAuthn credential,
// enforcing MaxWebAuthnCredentials and global credential ID uniqueness.
func (d *SQLDirectory) CreateWebAuthnCredential(user string, cred WebAuthnCredential) (id int64, err error) {
	uid, ok, err := d.userIDFor(user)
	if err != nil {
		return 0, err
	}
	if !ok {
		return 0, sql.ErrNoRows
	}
	tx, err := d.db.Begin()
	if err != nil {
		return 0, err
	}
	defer rollbackTx(tx, &err)
	var locked int64
	if err := tx.QueryRow(`SELECT id FROM users WHERE id = ? FOR UPDATE`, uid).Scan(&locked); err != nil {
		return 0, err
	}
	var count int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM user_webauthn_credentials WHERE user_id = ?`, uid).Scan(&count); err != nil {
		return 0, err
	}
	if count >= MaxWebAuthnCredentials {
		return 0, ErrTooManyWebAuthnCredentials
	}
	res, err := execInsertWebAuthnCred(tx, uid, cred)
	if err != nil {
		if isDuplicateKey(err) {
			return 0, ErrDuplicateWebAuthnCredential
		}
		return 0, err
	}
	id, err = res.LastInsertId()
	if err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

func execInsertWebAuthnCred(tx *sql.Tx, uid int64, cred WebAuthnCredential) (sql.Result, error) {
	created := cred.CreatedAt
	if created == 0 {
		created = time.Now().Unix()
	}
	aaguid := cred.AAGUID
	if len(aaguid) != 16 {
		aaguid = make([]byte, 16)
	}
	return tx.Exec(
		`INSERT INTO user_webauthn_credentials (
			user_id, credential_id, credential_id_hash, public_key, alg, aaguid,
			sign_count, name, transports, backup_eligible, backup_state, rp_id,
			created_at, last_used_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		uid, cred.CredentialID, hashCredID(cred.CredentialID), cred.PublicKey,
		cred.Alg, aaguid, cred.SignCount, normalizeCredName(cred.Name),
		strings.Join(cred.Transports, ","), boolTinyInt(cred.BackupEligible),
		boolTinyInt(cred.BackupState), capString(cred.RPID, 255), created, cred.LastUsedAt,
	)
}

func boolTinyInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

// ListWebAuthnCredentials returns all registered credentials for user, newest first.
func (d *SQLDirectory) ListWebAuthnCredentials(user string) (out []WebAuthnCredential, err error) {
	uid, ok, err := d.userIDFor(user)
	if err != nil || !ok {
		return nil, err
	}
	rows, err := d.db.Query(
		`SELECT id, user_id, credential_id, public_key, alg, aaguid, sign_count,
		        name, transports, backup_eligible, backup_state, rp_id, created_at, last_used_at
		   FROM user_webauthn_credentials WHERE user_id = ? ORDER BY id DESC`, uid)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		c, scanErr := scanWebAuthnCred(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

type credScanner interface {
	Scan(dest ...any) error
}

func scanWebAuthnCred(s credScanner) (WebAuthnCredential, error) {
	var c WebAuthnCredential
	var transports string
	var be, bs int
	err := s.Scan(
		&c.ID, &c.UserID, &c.CredentialID, &c.PublicKey, &c.Alg, &c.AAGUID,
		&c.SignCount, &c.Name, &transports, &be, &bs, &c.RPID, &c.CreatedAt, &c.LastUsedAt,
	)
	if err != nil {
		return WebAuthnCredential{}, err
	}
	c.BackupEligible = be != 0
	c.BackupState = bs != 0
	if transports != "" {
		c.Transports = strings.Split(transports, ",")
	}
	return c, nil
}

// GetWebAuthnCredentialByID fetches one credential along with its owner's
// canonical username and opaque user handle.
func (d *SQLDirectory) GetWebAuthnCredentialByID(credID []byte) (cred WebAuthnCredential, username string, userID int64, handle []byte, found bool, err error) {
	if len(credID) == 0 {
		return WebAuthnCredential{}, "", 0, nil, false, nil
	}
	var transports string
	var be, bs int
	var h []byte
	row := d.db.QueryRow(
		`SELECT c.id, c.user_id, c.credential_id, c.public_key, c.alg, c.aaguid, c.sign_count,
		        c.name, c.transports, c.backup_eligible, c.backup_state, c.rp_id, c.created_at, c.last_used_at,
		        u.username, COALESCE(uh.handle, '')
		   FROM user_webauthn_credentials c
		   JOIN users u ON u.id = c.user_id
		   LEFT JOIN user_webauthn_handles uh ON uh.user_id = c.user_id
		  WHERE c.credential_id_hash = ? AND c.credential_id = ?`,
		hashCredID(credID), credID)
	err = row.Scan(
		&cred.ID, &cred.UserID, &cred.CredentialID, &cred.PublicKey, &cred.Alg, &cred.AAGUID,
		&cred.SignCount, &cred.Name, &transports, &be, &bs, &cred.RPID, &cred.CreatedAt, &cred.LastUsedAt,
		&username, &h,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return WebAuthnCredential{}, "", 0, nil, false, nil
	}
	if err != nil {
		return WebAuthnCredential{}, "", 0, nil, false, err
	}
	cred.BackupEligible = be != 0
	cred.BackupState = bs != 0
	if transports != "" {
		cred.Transports = strings.Split(transports, ",")
	}
	return cred, username, cred.UserID, h, true, nil
}

// UpdateWebAuthnCredentialUsage atomically advances the signature counter and
// records last_used_at, rejecting cloned or replayed assertions whose counter
// failed to advance.
func (d *SQLDirectory) UpdateWebAuthnCredentialUsage(id int64, newSignCount uint32, backupState bool, now int64) (bool, error) {
	res, err := d.db.Exec(
		`UPDATE user_webauthn_credentials
		    SET sign_count = ?, backup_state = ?, last_used_at = ?
		  WHERE id = ? AND ((sign_count = 0 AND ? = 0) OR ? > sign_count)`,
		newSignCount, boolTinyInt(backupState), now, id, newSignCount, newSignCount)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// RenameWebAuthnCredential updates the user-visible label of one credential.
func (d *SQLDirectory) RenameWebAuthnCredential(user string, id int64, name string) (bool, error) {
	uid, ok, err := d.userIDFor(user)
	if err != nil || !ok {
		return false, err
	}
	res, err := d.db.Exec(
		`UPDATE user_webauthn_credentials SET name = ? WHERE id = ? AND user_id = ?`,
		normalizeCredName(name), id, uid)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// DeleteWebAuthnCredential deletes one credential owned by user. When the user
// holds no remaining WebAuthn credentials and TOTP is not enabled, its shared
// recovery codes are removed as well.
func (d *SQLDirectory) DeleteWebAuthnCredential(user string, id int64) (deleted bool, err error) {
	uid, ok, err := d.userIDFor(user)
	if err != nil || !ok {
		return false, err
	}
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer rollbackTx(tx, &err)
	var locked int64
	if err := tx.QueryRow(`SELECT id FROM users WHERE id = ? FOR UPDATE`, uid).Scan(&locked); err != nil {
		return false, err
	}
	res, err := tx.Exec(`DELETE FROM user_webauthn_credentials WHERE id = ? AND user_id = ?`, id, uid)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 {
		return false, err
	}
	if err := pruneOrphanRecoveryCodes(tx, uid); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

func pruneOrphanRecoveryCodes(tx *sql.Tx, uid int64) error {
	hasFactor, err := txHasActiveSecondFactor(tx, uid)
	if err != nil || hasFactor {
		return err
	}
	_, err = tx.Exec(`DELETE FROM user_totp_recovery WHERE user_id = ?`, uid)
	return err
}

func txHasActiveSecondFactor(tx *sql.Tx, uid int64) (bool, error) {
	var totpEnabled int
	err := tx.QueryRow(`SELECT enabled FROM user_totp WHERE user_id = ?`, uid).Scan(&totpEnabled)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if err == nil && totpEnabled != 0 {
		return true, nil
	}
	var credCount int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM user_webauthn_credentials WHERE user_id = ?`, uid).Scan(&credCount); err != nil {
		return false, err
	}
	return credCount > 0, nil
}

// HasWebAuthnCredentials reports whether user holds at least one registered
// WebAuthn credential.
func (d *SQLDirectory) HasWebAuthnCredentials(user string) (bool, error) {
	uid, ok, err := d.userIDFor(user)
	if err != nil || !ok {
		return false, err
	}
	var n int
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM user_webauthn_credentials WHERE user_id = ?`, uid).Scan(&n); err != nil {
		return false, err
	}
	return n > 0, nil
}

// CreateWebAuthnChallenge stores a single-use ceremony challenge with an expiry
// and Opportunistically purges stale challenges.
func (d *SQLDirectory) CreateWebAuthnChallenge(ch WebAuthnChallenge) error {
	if strings.TrimSpace(ch.ID) == "" {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return err
		}
		ch.ID = hex.EncodeToString(b)
	}
	if _, err := d.db.Exec(`DELETE FROM webauthn_challenges WHERE expires_at < ?`, time.Now().Unix()-60); err != nil {
		return err
	}
	_, err := d.db.Exec(
		`INSERT INTO webauthn_challenges (id, user_id, purpose, rp_id, origin, challenge, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		ch.ID, ch.UserID, ch.Purpose, ch.RPID, ch.Origin, ch.Challenge, ch.ExpiresAt)
	return err
}

// ConsumeWebAuthnChallenge atomically reads and deletes a challenge inside a
// transaction, ensuring single-use replay protection even under races.
func (d *SQLDirectory) ConsumeWebAuthnChallenge(id, purpose string, now int64) (ch WebAuthnChallenge, ok bool, err error) {
	if strings.TrimSpace(id) == "" {
		return WebAuthnChallenge{}, false, nil
	}
	tx, err := d.db.Begin()
	if err != nil {
		return WebAuthnChallenge{}, false, err
	}
	defer rollbackTx(tx, &err)
	err = tx.QueryRow(
		`SELECT id, user_id, purpose, rp_id, origin, challenge, expires_at
		   FROM webauthn_challenges WHERE id = ? FOR UPDATE`, id).
		Scan(&ch.ID, &ch.UserID, &ch.Purpose, &ch.RPID, &ch.Origin, &ch.Challenge, &ch.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return WebAuthnChallenge{}, false, nil
	}
	if err != nil {
		return WebAuthnChallenge{}, false, err
	}
	if _, err := tx.Exec(`DELETE FROM webauthn_challenges WHERE id = ?`, id); err != nil {
		return WebAuthnChallenge{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return WebAuthnChallenge{}, false, err
	}
	if ch.Purpose != purpose || ch.ExpiresAt < now {
		return WebAuthnChallenge{}, false, nil
	}
	return ch, true, nil
}

// ResolveActiveUserForPasskey checks account and domain eligibility (matching
// password authentication rules) for passwordless passkey logins.
func (d *SQLDirectory) ResolveActiveUserForPasskey(user string) (maildir string, mustChange bool, ok bool, err error) {
	row, found, err := d.resolve(strings.ToLower(strings.TrimSpace(user)))
	if err != nil || !found || !row.eligible() {
		return "", false, false, err
	}
	return d.storePath(row.maildir), row.mustChange, true, nil
}

// EnsureRecoveryCodes creates recovery codes for user only when none exist yet.
func (d *SQLDirectory) EnsureRecoveryCodes(user string, hashes []string) (created bool, err error) {
	uid, ok, err := d.userIDFor(user)
	if err != nil {
		return false, err
	}
	if !ok {
		return false, sql.ErrNoRows
	}
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer rollbackTx(tx, &err)
	var locked int64
	if err := tx.QueryRow(`SELECT id FROM users WHERE id = ? FOR UPDATE`, uid).Scan(&locked); err != nil {
		return false, err
	}
	var count int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM user_totp_recovery WHERE user_id = ?`, uid).Scan(&count); err != nil {
		return false, err
	}
	if count > 0 {
		return false, tx.Commit()
	}
	if err := insertRecoveryHashes(tx, uid, hashes); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// ReplaceRecoveryCodes replaces any existing recovery codes for user.
func (d *SQLDirectory) ReplaceRecoveryCodes(user string, hashes []string) (err error) {
	uid, ok, err := d.userIDFor(user)
	if err != nil {
		return err
	}
	if !ok {
		return sql.ErrNoRows
	}
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	if _, err := tx.Exec(`DELETE FROM user_totp_recovery WHERE user_id = ?`, uid); err != nil {
		return err
	}
	if err := insertRecoveryHashes(tx, uid, hashes); err != nil {
		return err
	}
	return tx.Commit()
}

func insertRecoveryHashes(tx *sql.Tx, uid int64, hashes []string) error {
	for _, h := range hashes {
		if _, err := tx.Exec(
			`INSERT INTO user_totp_recovery (user_id, code_hash, used_at) VALUES (?, ?, 0)`,
			uid, h); err != nil {
			return err
		}
	}
	return nil
}

// ClearUserSecondFactor removes all TOTP enrollments, WebAuthn credentials,
// and recovery codes for user inside one transaction.
func (d *SQLDirectory) ClearUserSecondFactor(user string) (err error) {
	uid, ok, err := d.userIDFor(user)
	if err != nil || !ok {
		return err
	}
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	for _, stmt := range []string{
		`DELETE FROM user_totp_recovery WHERE user_id = ?`,
		`DELETE FROM user_totp WHERE user_id = ?`,
		`DELETE FROM user_webauthn_credentials WHERE user_id = ?`,
		`DELETE FROM user_webauthn_handles WHERE user_id = ?`,
	} {
		if _, err := tx.Exec(stmt, uid); err != nil {
			return err
		}
	}
	return tx.Commit()
}
