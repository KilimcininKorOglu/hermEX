package directory

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"hermex/internal/logging"
)

// MaxAppPasswords bounds how many credentials one account may hold. Every one of
// them is a way into the mailbox, so an unbounded list is an unbounded attack
// surface the user has stopped reading.
const MaxAppPasswords = 20

// appSecretBytes is one credential's entropy. Eighty bits is past guessing, which
// is what lets the stored form be a plain digest.
const appSecretBytes = 10

// ErrTooManyAppPasswords reports that the account already holds the maximum.
var ErrTooManyAppPasswords = errors.New("directory: too many app passwords")

// appEncoding drops the padding and reads back case-insensitively, so the user
// may type the credential as they were shown it or as their client lowercases it.
var appEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// AppPassword is one stored credential as the user sees it. The secret itself is
// never returned after it is minted, because only its hash is kept.
type AppPassword struct {
	ID         int64
	Name       string
	CreatedAt  int64
	LastUsedAt int64
}

// AppPasswordStore is the optional directory capability the protocol logins and
// the webmail settings reach for. A directory without it has no app passwords,
// so a protocol login falls back to the account password exactly as before.
type AppPasswordStore interface {
	CreateAppPassword(user, name string) (secret string, err error)
	ListAppPasswords(user string) ([]AppPassword, error)
	DeleteAppPassword(user string, id int64) (bool, error)
	AuthenticateAppPassword(user, password string) (maildir string, ok bool)
}

// hashAppSecret returns the stored form. Normalisation happens here and nowhere
// else, so a secret hashes the same at mint time and at every login.
func hashAppSecret(secret string) string {
	n := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	sum := sha256.Sum256([]byte(n))
	return hex.EncodeToString(sum[:])
}

// CreateAppPassword mints a credential for one mail program and returns the
// secret, which is shown to the user once and never stored.
func (d *SQLDirectory) CreateAppPassword(user, name string) (string, error) {
	id, ok, err := d.userIDFor(user)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", sql.ErrNoRows
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = "Mail client"
	}
	name = capString(name, 64)
	b := make([]byte, appSecretBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	secret := appEncoding.EncodeToString(b)
	ntHash, err := d.wrapNTHash(wrapAppPassNTHash, secret)
	if err != nil {
		return "", err
	}
	if err := d.insertAppPassword(id, name, hashAppSecret(secret), ntHash); err != nil {
		return "", err
	}
	return secret, nil
}

// insertAppPassword stores one credential unless the account already holds
// MaxAppPasswords. The account row is locked for the count and the insert, so
// concurrent mints cannot all read a count under the cap and all insert.
func (d *SQLDirectory) insertAppPassword(userID int64, name, hash, ntHash string) (err error) {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	var locked int64
	if err := tx.QueryRow(`SELECT id FROM users WHERE id = ? FOR UPDATE`, userID).Scan(&locked); err != nil {
		return err
	}
	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM app_passwords WHERE user_id = ?`, userID).Scan(&n); err != nil {
		return err
	}
	if n >= MaxAppPasswords {
		return ErrTooManyAppPasswords
	}
	if _, err := tx.Exec(
		`INSERT INTO app_passwords (user_id, name, secret_hash, nt_hash, created_at, last_used_at) VALUES (?, ?, ?, ?, ?, 0)`,
		userID, name, hash, ntHash, time.Now().Unix()); err != nil {
		return err
	}
	return tx.Commit()
}

// ListAppPasswords returns the account's credentials, newest first, without
// their secrets.
func (d *SQLDirectory) ListAppPasswords(user string) (out []AppPassword, err error) {
	id, ok, err := d.userIDFor(user)
	if err != nil || !ok {
		return nil, err
	}
	rows, err := d.db.Query(
		`SELECT id, name, created_at, last_used_at FROM app_passwords WHERE user_id = ? ORDER BY id DESC`, id)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var p AppPassword
		if err := rows.Scan(&p.ID, &p.Name, &p.CreatedAt, &p.LastUsedAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// DeleteAppPassword revokes one credential. The user id is part of the condition
// rather than checked beforehand, so a caller cannot revoke another account's
// credential by guessing its id.
func (d *SQLDirectory) DeleteAppPassword(user string, id int64) (bool, error) {
	uid, ok, err := d.userIDFor(user)
	if err != nil || !ok {
		return false, err
	}
	res, err := d.db.Exec(`DELETE FROM app_passwords WHERE id = ? AND user_id = ?`, id, uid)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// matchAppPassword returns the id of the account's credential the submitted
// secret matches, or 0. Every stored hash is compared even after a match, so the
// answer's timing does not say which credential was used, or how many exist.
func (d *SQLDirectory) matchAppPassword(userID int64, password string) (matched int64, err error) {
	rows, err := d.db.Query(`SELECT id, secret_hash FROM app_passwords WHERE user_id = ?`, userID)
	if err != nil {
		return 0, err
	}
	defer closeRows(rows, &err)
	want := hashAppSecret(password)
	for rows.Next() {
		var id int64
		var h string
		if err := rows.Scan(&id, &h); err != nil {
			return 0, err
		}
		if subtle.ConstantTimeCompare([]byte(h), []byte(want)) == 1 {
			matched = id
		}
	}
	return matched, rows.Err()
}

// AuthenticateAppPassword verifies a credential and returns the account's
// mailbox path.
func (d *SQLDirectory) AuthenticateAppPassword(user, password string) (string, bool) {
	// The same resolution and eligibility rules the account password goes
	// through: exactly one of username, altname or alias, an active mail user in
	// an active domain, with a mailbox. A credential must not outlive the account
	// being disabled. A forced password change closes every client protocol, the
	// same as Authenticate, so a credential minted before an admin reset does not
	// keep the account open while its owner has not chosen a new password.
	row, found, err := d.resolve(strings.ToLower(strings.TrimSpace(user)))
	if err != nil || !found || !row.eligible() || row.mustChange || strings.TrimSpace(password) == "" {
		return "", false
	}
	matched, err := d.matchAppPassword(row.id, password)
	if err != nil || matched == 0 {
		return "", false
	}
	path := d.storePath(row.maildir)
	d.backfillAppPassNTHash(matched, strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(password), " ", "")))
	// Best-effort: the login has already succeeded, so a failed write must not
	// turn it into a failure. It only feeds the "last used" column the user reads
	// when deciding which credential to revoke.
	if _, err := d.db.Exec(`UPDATE app_passwords SET last_used_at = ? WHERE id = ?`, time.Now().Unix(), matched); err != nil {
		d.warn("directory.apppassword_last_used.fail", err, logging.Fields{"id": matched})
	}
	d.touchLastLogin(row.id)
	return path, true
}

// AuthenticateProtocol is what every client protocol calls: IMAP, POP3, SMTP
// submission, ActiveSync, EWS, DAV and MAPI. None of them can ask for a second
// factor, so an account that has enrolled one accepts ONLY an app password here.
// An account without a second factor keeps accepting its own password, so
// nothing changes for a user who has not asked for one.
//
// A directory that cannot say whether the account is enrolled denies the login,
// because the permissive answer is the one that admits the account password to a
// protocol the second factor was supposed to close.
func (d *SQLDirectory) AuthenticateProtocol(user, password string) (string, bool) {
	if required, err := d.DomainRequiresOAuth(user); err == nil && required {
		return "", false
	}
	enabled, err := SecondFactorEnabled(d, user)
	if err != nil {
		return "", false
	}
	if !enabled {
		if path, ok := d.Authenticate(user, password); ok {
			return path, true
		}
	}
	return d.AuthenticateAppPassword(user, password)
}

// ClientAuthenticator is the minimum a protocol server holds. AuthenticateClient
// reaches past it for the app-password capability when the directory has one.
type ClientAuthenticator interface {
	Authenticate(user, password string) (maildir string, ok bool)
}

// AuthenticateProtocolWithContext authenticates a client mail protocol login
// while enforcing conditional access rules with exact password vs app_password
// distinction.
func (d *SQLDirectory) AuthenticateProtocolWithContext(user, password, protocol, clientIP string) (string, bool, string) {
	if required, err := d.DomainRequiresOAuth(user); err == nil && required {
		return "", false, "oauth2_required"
	}
	enabled, err := SecondFactorEnabled(d, user)
	if err != nil {
		return "", false, "policy_unavailable"
	}
	if !enabled {
		if path, ok, handled, reason := d.tryPasswordWithCA(user, password, protocol, clientIP); handled {
			return path, ok, reason
		}
	}
	return d.tryAppPasswordWithCA(user, password, protocol, clientIP)
}

func (d *SQLDirectory) tryPasswordWithCA(user, password, protocol, clientIP string) (path string, ok, handled bool, reason string) {
	p, authed := d.Authenticate(user, password)
	if !authed {
		return "", false, false, ""
	}
	dec := CheckConditionalAccess(d, ConditionalAccessInput{User: user, Protocol: protocol, AuthMethod: "password", ClientIP: clientIP})
	if dec.Allowed {
		return p, true, true, ""
	}
	if apPath, apOK, apReason := d.tryAppPasswordWithCA(user, password, protocol, clientIP); apOK {
		return apPath, true, true, apReason
	}
	d.warn("auth.conditional_access.denied", nil, logging.Fields{"user": user, "protocol": protocol, "method": "password", "reason": dec.Reason, "policy_id": dec.PolicyID})
	return "", false, true, dec.Reason
}

func (d *SQLDirectory) tryAppPasswordWithCA(user, password, protocol, clientIP string) (string, bool, string) {
	path, ok := d.AuthenticateAppPassword(user, password)
	if !ok {
		return "", false, ""
	}
	dec := CheckConditionalAccess(d, ConditionalAccessInput{User: user, Protocol: protocol, AuthMethod: "app_password", ClientIP: clientIP})
	if !dec.Allowed {
		d.warn("auth.conditional_access.denied", nil, logging.Fields{"user": user, "protocol": protocol, "method": "app_password", "reason": dec.Reason, "policy_id": dec.PolicyID})
		return "", false, dec.Reason
	}
	return path, true, ""
}

// AuthenticateClientContext authenticates a client protocol login and evaluates
// conditional access rules when the directory supports them.
func AuthenticateClientContext(auth ClientAuthenticator, user, password, protocol, clientIP string) (string, bool) {
	if p, ok := auth.(interface {
		AuthenticateProtocolWithContext(user, password, protocol, clientIP string) (string, bool, string)
	}); ok {
		path, authed, reason := p.AuthenticateProtocolWithContext(user, password, protocol, clientIP)
		if !authed && reason != "" {
			return "", false
		}
		return path, authed
	}
	return AuthenticateClient(auth, user, password)
}

// AuthenticateClient is the single entry point for a client protocol login. It
// lives here rather than in each protocol package so the seven of them cannot
// drift: a directory that supports app passwords routes through
// AuthenticateProtocol, and one that does not keeps the previous behavior.
func AuthenticateClient(auth ClientAuthenticator, user, password string) (string, bool) {
	if p, ok := auth.(interface {
		AuthenticateProtocol(user, password string) (string, bool)
	}); ok {
		return p.AuthenticateProtocol(user, password)
	}
	return auth.Authenticate(user, password)
}
