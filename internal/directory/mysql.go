package directory

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"math"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"hermex/internal/crypt"
	"hermex/internal/logging"
	"hermex/internal/migrate"
	"hermex/internal/objectstore"
	"hermex/internal/subaddress"
)

// privilege_bits: the service privileges a user holds. The bit positions match
// the reference's wire-shared column, so a value reads the same regardless of who
// wrote it. POP3/IMAP, SMTP and CHGPASSWD are plain bits (set = granted). WEB/EAS/
// DAV use the DETAIL1 opt-out convention: they default to granted and are revoked
// only when DETAIL1 is set AND the service's own bit is clear, so a legacy row
// (DETAIL1 unset) reads every service granted. (Chat/Video/Files/Archive bits
// exist in the reference but address subsystems hermEX does not have, so they are
// not modeled here; UpdateUser preserves them untouched.)
const (
	privIMAPPOP3  = 1 << 0
	privSMTP      = 1 << 1
	privChgPasswd = 1 << 2
	privDetail1   = 1 << 8
	privWeb       = 1 << 9
	privEAS       = 1 << 10
	privDAV       = 1 << 11
	privSieve     = 1 << 12
	privJMAP      = 1 << 13
)

// SQLDirectory is a MariaDB/MySQL-backed account directory (the internal spec):
// it resolves an address over username/altname/alias,
// gates on account status, domain status, and object class, and verifies
// crypt(3) sha512 passwords. It implements both Accounts and Authenticator.
type SQLDirectory struct {
	db            *sql.DB
	verifier      LDAPVerifier  // verifies LDAP-mastered (externid) logins; nil => denied
	oauthVerifier OAuthVerifier // verifies OAuth2 Bearer tokens; nil => denied
	// spamRetain is the runtime spam-history retention bound RecordSpamVerdict
	// enforces. It is held atomically so the MTA's poll can update an operator's
	// edited value while inbound sessions record verdicts concurrently, with no
	// restart. NewSQL seeds it with the built-in default.
	spamRetain atomic.Int64
	// keySecret is the derived at-rest wrapping key for the private keys this
	// directory stores; nil leaves them in plaintext. Held atomically because a
	// daemon installs it once at startup while nothing else is running, and every
	// later read is concurrent.
	keySecret atomic.Pointer[[]byte]
	// logger records best-effort failures (rewraps, lock teardown, maildir
	// removal) that do not fail the caller's operation. Nil-safe via Emit.
	logger           atomic.Pointer[logging.Logger]
	clusterHooks     atomic.Pointer[ClusterHooks]
	auditMu          sync.Mutex
	auditQueues      map[int]*auditShardQueue
	replicaMu        sync.RWMutex
	replicaDB        *sql.DB
	replicaDSN       string
	replicaTarget    string
	replicaErr       string
	replicaUpdatedAt int64
	replicaQueries   atomic.Uint64
	replicaFallbacks atomic.Uint64
}

// NewSQL wraps an open database handle. A user's mailbox store is the object
// store rooted at the maildir directory.
func NewSQL(db *sql.DB) *SQLDirectory {
	d := &SQLDirectory{db: db}
	d.spamRetain.Store(defaultSpamHistoryRetain)
	return d
}

// DB exposes the primary MariaDB handle for read-only operational telemetry
// such as hermex-bench SHOW GLOBAL STATUS IOPS deltas.
func (d *SQLDirectory) DB() *sql.DB {
	return d.db
}

// SetLogger installs the structured logger for best-effort failures that do not
// fail the caller's operation. Nil clears it.
func (d *SQLDirectory) SetLogger(l *logging.Logger) {
	d.logger.Store(l)
}

// warn records a best-effort failure without changing the caller's outcome.
func (d *SQLDirectory) warn(name string, err error, fields logging.Fields) {
	if err == nil {
		return
	}
	l := d.logger.Load()
	if l == nil {
		// No daemon logger (an admin CLI command, a test): stderr, so the
		// failure is still visible rather than dropped by a nil Emit.
		log.Printf("directory: %s: %v %v", name, err, fields)
		return
	}
	l.Emit(logging.Event{
		Level:     logging.LevelWarn,
		Subsystem: logging.Directory,
		Name:      name,
		Fields:    fields,
		Err:       err.Error(),
	})
}

// EnsureSchema brings the directory database to the latest schema version,
// applying any pending migrations once and recording each in schema_migrations.
// It is safe to call on every startup: an up-to-date database is left untouched,
// and one recorded newer than this binary is refused rather than downgraded.
func (d *SQLDirectory) EnsureSchema() error {
	if err := migrate.Run(context.Background(), &migrate.MySQLDriver{DB: d.db}, 0, directoryMigrations); err != nil {
		return fmt.Errorf("directory: apply schema: %w", err)
	}
	d.wrapLDAPBindPasswords()
	d.syncHideMasks()
	d.seedBuiltinHolidayPacks()
	return nil
}

// storePath returns the object store directory for a maildir. The store is
// rooted at the maildir itself (its databases and content directories live
// inside).
func (d *SQLDirectory) storePath(maildir string) string {
	return maildir
}

// loginRow is one resolved candidate from the username/altname/alias union.
type loginRow struct {
	id           int64 // the resolved user's row id, which an alias login also needs
	password     string
	maildir      string
	addrStatus   int
	displayType  int
	domainStatus int
	externid     []byte // non-nil => the account is mastered in an LDAP directory
	domainID     int64  // the account's domain (address-book scope, selects its LDAP binding)
	orgID        int64  // the account's organization
	homeserver   int    // the account's assigned backend pod ID
	mustChange   bool   // true => an admin reset requires a forced password change
	ntHash       string // key-secret-wrapped 16-byte NT hash (hex)
}

// eligibleDelivery reports whether a resolved row can receive mail: an active
// account (NORMAL or shared mailbox) in an active domain, with a mailbox.
func (r loginRow) eligibleDelivery() bool {
	if r.domainStatus != 0 || r.maildir == "" {
		return false
	}
	u := r.addrStatus & afUserMask
	return (u == afUserNormal || u == afUserSharedMbox) && r.addrStatus&afDomainMask == 0
}

// eligible reports whether a resolved row may authenticate at all: an active
// mail user in an active domain, with a mailbox. Every credential the account
// holds is checked against it, so disabling an account closes its app passwords
// at the same moment it closes its password.
func (r loginRow) eligible() bool {
	return r.displayType == dtMailuser &&
		r.addrStatus&afUserMask == afUserNormal && r.addrStatus&afDomainMask == 0 &&
		r.domainStatus == 0 && r.maildir != ""
}

// resolve runs the three-key resolution: the input must match
// exactly one of users.username, altnames.altname, or aliases.aliasname. Zero
// rows (no such address) and more than one (ambiguous) are both a non-match.
func (d *SQLDirectory) resolve(addr string) (row loginRow, ok bool, err error) {
	row, ok, err = d.resolveDirect(addr)
	if err != nil || ok {
		return row, ok, err
	}
	rewritten, mirrored, rErr := d.rewriteDomainAlias(addr)
	if rErr != nil || !mirrored {
		return loginRow{}, false, rErr
	}
	return d.resolveDirect(rewritten)
}

func (d *SQLDirectory) resolveDirect(addr string) (row loginRow, ok bool, err error) {
	const q = `
SELECT u.id, u.password, u.maildir, u.address_status, u.display_type, d.domain_status, u.externid, u.domain_id, d.org_id, u.homeserver, u.must_change_password, u.nt_hash
  FROM users u JOIN domains d ON u.domain_id = d.id
 WHERE u.username = ?
UNION
SELECT u.id, u.password, u.maildir, u.address_status, u.display_type, d.domain_status, u.externid, u.domain_id, d.org_id, u.homeserver, u.must_change_password, u.nt_hash
  FROM users u JOIN domains d ON u.domain_id = d.id
  JOIN altnames a ON a.user_id = u.id
 WHERE a.altname = ?
UNION
SELECT u.id, u.password, u.maildir, u.address_status, u.display_type, d.domain_status, u.externid, u.domain_id, d.org_id, u.homeserver, u.must_change_password, u.nt_hash
  FROM users u JOIN domains d ON u.domain_id = d.id
  JOIN aliases al ON al.mainname = u.username
 WHERE al.aliasname = ? AND (al.expires_at = 0 OR al.expires_at > ?)
 LIMIT 2`
	rows, err := d.db.Query(q, addr, addr, addr, time.Now().Unix())
	if err != nil {
		return loginRow{}, false, err
	}
	defer closeRows(rows, &err)
	var out []loginRow
	for rows.Next() {
		var r loginRow
		var mustChange int
		if err := rows.Scan(&r.id, &r.password, &r.maildir, &r.addrStatus, &r.displayType, &r.domainStatus, &r.externid, &r.domainID, &r.orgID, &r.homeserver, &mustChange, &r.ntHash); err != nil {
			return loginRow{}, false, err
		}
		r.mustChange = mustChange != 0
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return loginRow{}, false, err
	}
	if len(out) != 1 {
		return loginRow{}, false, nil
	}
	return out[0], true, nil
}

// authenticateRow verifies a login the way Authenticate does, resolve to exactly
// one row, require an active MAILUSER account in an active domain, then verify the
// crypt(3) password, and reports whether the account is flagged for a forced
// password change. ok is false for bad credentials or an ineligible account.
// decoyPasswordHash is a valid sha512-crypt hash of a value no user holds. When a
// login names no usable account, authenticateRow still runs one verify against it
// so an absent (or disabled) user costs the same KDF work as a present one with a
// wrong password, closing the timing oracle that would otherwise enumerate valid
// addresses.
// It is generated at cryptRounds, and a test holds it there: a decoy cheaper than
// a real hash costs a fraction of the time a real verify does, which reopens the
// oracle it exists to close.
const decoyPasswordHash = "$6$rounds=600000$GHkoWOKQaU6pWMTt$x3tHgHwTI/JGcBXzdL1z8X2beEFisrjPQ.CQe0G.UHR5zgXYjDocrjMIefupwYN5w8QCdlgKZWZc3/12pU6F2/"

type authResult struct {
	path       string
	mustChange bool
	ok         bool
}

func (d *SQLDirectory) authenticateRow(user, password string) authResult {
	login := strings.ToLower(strings.TrimSpace(user))
	row, found, err := d.resolve(login)
	// A missing, wrong-type, disabled, or maildir-less account must not short-circuit
	// before the password check: that timing difference leaks which addresses exist.
	// Run the same-cost decoy verify and fall through to the uniform failure return.
	usable := err == nil && found && row.eligible()
	if !usable {
		sqlCryptVerify(password, activeDecoyHash)
		return authResult{}
	}
	if !d.verifyPassword(row, login, password) {
		return authResult{}
	}
	d.touchLastLogin(row.id)
	return authResult{path: d.storePath(row.maildir), mustChange: row.mustChange, ok: true}
}

// touchLastLogin updates users.last_login_at at most once every 15 minutes per
// account so authentication bursts do not create unnecessary write contention.
func (d *SQLDirectory) touchLastLogin(userID int64) {
	if userID <= 0 {
		return
	}
	now := time.Now().Unix()
	cutoff := now - 900
	if _, err := d.db.Exec(
		`UPDATE users SET last_login_at = ? WHERE id = ? AND last_login_at < ?`,
		now, userID, cutoff,
	); err != nil {
		d.warn("directory.last_login.fail", err, logging.Fields{"user_id": userID})
	}
}

// Authenticate verifies a login for normal service access and returns the user's
// mailbox store path. An account an admin reset flagged for a forced password
// change is denied here, so a temporary password cannot be used on any client
// protocol (IMAP/POP3/SMTP submission/EWS/ActiveSync/MAPI/DAV). The webmail
// remediation flow uses AuthenticateAllowingPasswordChange to let the user reach
// the forced-change screen and clear the flag.
func (d *SQLDirectory) Authenticate(user, password string) (string, bool) {
	res := d.authenticateRow(user, password)
	if !res.ok || res.mustChange {
		return "", false
	}
	return res.path, true
}

// AuthenticateAllowingPasswordChange verifies a login the same way as Authenticate
// but admits an account that must change its password, so the webmail login and
// current-password check can authenticate the user into the forced-change screen.
// Only that remediation channel uses it; every other protocol uses Authenticate.
func (d *SQLDirectory) AuthenticateAllowingPasswordChange(user, password string) (string, bool) {
	res := d.authenticateRow(user, password)
	return res.path, res.ok
}

// verifyPassword checks a login's password the way its account is mastered: an
// account with an externid is verified against the LDAP connection its domain is
// bound to (bind-to-verify), every other account against its stored crypt(3) hash.
// An LDAP-mastered account whose domain has no binding, or for which no
// verifier is installed, is denied rather than silently falling back to a local
// hash it does not own.
func (d *SQLDirectory) verifyPassword(row loginRow, login, password string) bool {
	if len(row.externid) == 0 {
		if !sqlCryptVerify(password, row.password) {
			return false
		}
		d.upgradeHash(login, row.password, password)
		d.backfillUserNTHash(row, password)
		return true
	}
	// An empty simple bind is an unauthenticated bind that many servers accept
	// (RFC 4513 section 5.1.2), so it is refused here for every verifier.
	if d.verifier == nil || password == "" {
		return false
	}
	cfg, ok, err := d.LDAPConfigForDomain(row.domainID)
	if err != nil {
		d.warn("directory.ldap_binding.fail", err, logging.Fields{"domain_id": row.domainID})
		return false
	}
	if !ok {
		return false
	}
	verified, err := d.verifier.Verify(cfg, login, password)
	if err != nil {
		d.warn("directory.ldap_verify.fail", err, logging.Fields{"domain_id": row.domainID})
		return false
	}
	return verified
}

// upgradeHash re-stores a password at the current work factor once its owner has
// proved it. The factor is baked into each hash, so raising it reaches only
// passwords that are set again; without this every account keeps the factor it was
// created with forever and the raise protects nobody who is already a user. The
// plaintext is in hand precisely because the verify just succeeded, and this is the
// only moment it ever will be.
//
// Best-effort: the login has already succeeded, so a write failure must never turn
// a correct password into a rejected one. It runs at most once per account, since
// the next login finds the hash already at the current factor.
func (d *SQLDirectory) upgradeHash(login, stored, password string) {
	if !needsRehash(stored) {
		return
	}
	updated, err := d.storePassword(login, password)
	if err == nil && !updated {
		err = errRehashNotStored
	}
	d.warn("directory.rehash.fail", err, logging.Fields{"user": login})
}

// errRehashNotStored reports a sign-in re-hash whose update matched no account.
var errRehashNotStored = errors.New("directory: the re-hashed password matched no account")

func (d *SQLDirectory) resolveRouteRow(addr string) (string, int, bool) {
	row, ok, err := d.resolve(addr)
	if err == nil && ok && row.eligibleDelivery() {
		return d.storePath(row.maildir), row.homeserver, true
	}
	return "", 0, false
}

func (d *SQLDirectory) resolveMaildir(addr string) (string, bool) {
	path, _, ok := d.resolveRouteRow(addr)
	return path, ok
}

// ResolveRoute maps a recipient address to its store path and assigned homeserver node ID.
func (d *SQLDirectory) ResolveRoute(address string) (string, int, bool) {
	norm := strings.ToLower(strings.TrimSpace(address))
	if path, hs, ok := d.resolveRouteRow(norm); ok {
		return path, hs, true
	}
	if path, hs, ok := d.resolveMaskedRouteRow(norm); ok {
		return path, hs, true
	}
	sub := subaddress.Parse(norm)
	if sub.OK && d.PlusAddressingEnabled(AddressDomain(norm)) {
		return d.resolveRouteRow(sub.Base)
	}
	return "", 0, false
}

// Resolve maps a recipient address to the store path it is delivered to,
// accepting it only when the account can receive (NORMAL or shared mailbox) and
// its domain is active. Unknown addresses refuse.
//
// RFC 5233 subaddresses (e.g. user+tag@domain) resolve to the base mailbox when
// no explicit account, altname or alias matches the full tagged address and the
// domain has plus addressing enabled.
func (d *SQLDirectory) Resolve(address string) (string, bool) {
	norm := strings.ToLower(strings.TrimSpace(address))
	if path, ok := d.resolveMaildir(norm); ok {
		return path, true
	}
	if path, _, ok := d.resolveMaskedRouteRow(norm); ok {
		return path, true
	}
	sub := subaddress.Parse(norm)
	if sub.OK && d.PlusAddressingEnabled(AddressDomain(norm)) {
		return d.resolveMaildir(sub.Base)
	}
	return "", false
}

// PlusAddressingEnabled reports whether plus addressing (RFC 5233 detail tag
// parsing) is active for the named domain. An unknown or inactive domain reports
// false.
func (d *SQLDirectory) PlusAddressingEnabled(domain string) bool {
	dom := strings.ToLower(strings.TrimSpace(domain))
	var flag int
	err := d.db.QueryRow(
		`SELECT plus_addressing FROM domains WHERE domainname = ? AND domain_status = 0`,
		dom).Scan(&flag)
	if err == nil {
		return flag != 0
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false
	}
	canon, ok, cErr := d.resolveCanonicalDomain(dom)
	if cErr != nil || !ok || strings.EqualFold(canon, dom) {
		return false
	}
	err = d.db.QueryRow(
		`SELECT plus_addressing FROM domains WHERE domainname = ? AND domain_status = 0`,
		canon).Scan(&flag)
	return err == nil && flag != 0
}

// IsLocalDomain implements LocalDomains: a domain is local when it exists in the
// domains table and is active (domain_status = 0), or when it is an active
// domain alias targeting an active primary domain.
func (d *SQLDirectory) IsLocalDomain(domain string) (bool, error) {
	dom := strings.ToLower(strings.TrimSpace(domain))
	var one int
	err := d.db.QueryRow(
		`SELECT 1 FROM domains WHERE domainname = ? AND domain_status = 0`,
		dom).Scan(&one)
	if err == nil {
		return true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	err = d.db.QueryRow(
		`SELECT 1
		   FROM domain_aliases da
		   JOIN domains d ON d.id = da.target_domain_id
		  WHERE da.alias_domain = ? AND da.status = 0 AND d.domain_status = 0`,
		dom).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// Identities implements Identifier: the addresses login may send as, its
// canonical username plus every alias (aliases.mainname) and altname
// (altnames.user_id) bound to that user. login may itself be a username, alias,
// or altname; an unknown login yields no identities (the webmail then permits
// send-as-self only).
func (d *SQLDirectory) Identities(login string) (out []string, err error) {
	login = strings.ToLower(strings.TrimSpace(login))
	id, username, found, err := d.lookupIdentityOwner(login)
	if err != nil {
		return nil, err
	}
	if !found {
		return d.identitiesFallback(login)
	}
	base, err := d.directIdentities(id, username)
	if err != nil {
		return nil, err
	}
	expanded, err := d.expandDomainAliasIdentities(base)
	if err != nil {
		return nil, err
	}
	return d.appendActiveMaskedIdentities(expanded, id)
}

func (d *SQLDirectory) lookupIdentityOwner(login string) (int64, string, bool, error) {
	var id int64
	var username string
	err := d.db.QueryRow(`
SELECT u.id, u.username FROM users u WHERE u.username = ?
UNION
SELECT u.id, u.username FROM users u JOIN aliases al ON al.mainname = u.username WHERE al.aliasname = ? AND (al.expires_at = 0 OR al.expires_at > ?)
UNION
SELECT u.id, u.username FROM users u JOIN altnames a ON a.user_id = u.id WHERE a.altname = ?
LIMIT 1`, login, login, time.Now().Unix(), login).Scan(&id, &username)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", false, nil
	}
	if err != nil {
		return 0, "", false, err
	}
	return id, username, true, nil
}

func (d *SQLDirectory) identitiesFallback(login string) ([]string, error) {
	if rewritten, ok, err := d.rewriteDomainAlias(login); err != nil {
		return nil, err
	} else if ok {
		return d.Identities(rewritten)
	}
	sub := subaddress.Parse(login)
	if sub.OK && d.PlusAddressingEnabled(AddressDomain(login)) {
		return d.Identities(sub.Base)
	}
	return nil, nil
}

func (d *SQLDirectory) directIdentities(id int64, username string) (out []string, err error) {
	out = []string{username}
	rows, err := d.db.Query(`
SELECT aliasname FROM aliases
 WHERE mainname = ?
   AND (expires_at = 0 OR expires_at > ?)
   AND (LOCATE('@', aliasname) = 0
        OR SUBSTRING_INDEX(aliasname, '@', -1) IN (SELECT domainname FROM domains))
UNION
SELECT altname FROM altnames
 WHERE user_id = ?
   AND (LOCATE('@', altname) = 0
        OR SUBSTRING_INDEX(altname, '@', -1) IN (SELECT domainname FROM domains))`, username, time.Now().Unix(), id)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (d *SQLDirectory) expandDomainAliasIdentities(base []string) ([]string, error) {
	seen := make(map[string]bool, len(base))
	out := make([]string, 0, len(base))
	aliasCache := map[string][]string{}
	for i := range base {
		addr := strings.ToLower(strings.TrimSpace(base[i]))
		if addr != "" && !seen[addr] {
			seen[addr] = true
			out = append(out, base[i])
		}
		var err error
		out, err = d.appendAliasesForIdentity(out, seen, aliasCache, addr)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (d *SQLDirectory) appendAliasesForIdentity(out []string, seen map[string]bool, cache map[string][]string, addr string) ([]string, error) {
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 || at == len(addr)-1 {
		return out, nil
	}
	local, dom := addr[:at+1], addr[at+1:]
	aliases, cached := cache[dom]
	if !cached {
		loaded, err := d.aliasDomainsForTarget(dom, true)
		if err != nil {
			return nil, err
		}
		cache[dom] = loaded
		aliases = loaded
	}
	for i := range aliases {
		cand := local + aliases[i]
		if !seen[cand] {
			seen[cand] = true
			out = append(out, cand)
		}
	}
	return out, nil
}

// Maildirs implements MailboxLister: the distinct store paths of every
// login-capable user mailbox, a normal MAILUSER account in an active domain
// with a maildir. These are exactly the accounts that can schedule a send, so
// the send-later spooler scans their Outboxes; disabled accounts and non-mailbox
// objects (distribution lists, rooms) are skipped.
func (d *SQLDirectory) Maildirs() (out []string, err error) {
	return d.maildirsFiltered("", nil)
}

// MaildirsByHomeserver returns active login-capable mailbox paths assigned to nodeID.
func (d *SQLDirectory) MaildirsByHomeserver(nodeID int) (out []string, err error) {
	return d.maildirsFiltered(" AND u.homeserver = ?", []any{nodeID})
}

func (d *SQLDirectory) maildirsFiltered(extraWhere string, extraArgs []any) (out []string, err error) {
	// #nosec G202 -- extraWhere is supplied internally as a static literal
	q := `
SELECT DISTINCT u.maildir
  FROM users u JOIN domains d ON u.domain_id = d.id
 WHERE u.maildir <> ''
   AND u.display_type = ?
   AND (u.address_status & ?) = ?
   AND (u.address_status & ?) = 0
   AND d.domain_status = 0` + extraWhere
	args := append([]any{dtMailuser, afUserMask, afUserNormal, afDomainMask}, extraArgs...)
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var maildir string
		if err := rows.Scan(&maildir); err != nil {
			return nil, err
		}
		out = append(out, d.storePath(maildir))
	}
	return out, rows.Err()
}

// CountActiveMailboxesOtherHomeserver reports how many active login-capable mailboxes
// reside on backend nodes other than nodeID.
func (d *SQLDirectory) CountActiveMailboxesOtherHomeserver(nodeID int) (int64, error) {
	var n int64
	err := d.db.QueryRow(`
SELECT COUNT(*)
  FROM users u JOIN domains d ON u.domain_id = d.id
 WHERE u.maildir <> ''
   AND u.display_type = ?
   AND (u.address_status & ?) = ?
   AND (u.address_status & ?) = 0
   AND d.domain_status = 0
   AND u.homeserver <> ?`, dtMailuser, afUserMask, afUserNormal, afDomainMask, nodeID).Scan(&n)
	return n, err
}

// MailboxOwners implements MailboxOwnerLister over the accounts Maildirs lists,
// each mailbox with the account that owns it. A maildir recorded on two accounts
// is listed once, under the first username.
func (d *SQLDirectory) MailboxOwners() (out []MailboxOwner, err error) {
	return d.mailboxOwnersFiltered("", nil)
}

// MailboxOwnersByHomeserver returns MailboxOwner entries hosted on nodeID.
func (d *SQLDirectory) MailboxOwnersByHomeserver(nodeID int) (out []MailboxOwner, err error) {
	return d.mailboxOwnersFiltered(" AND u.homeserver = ?", []any{nodeID})
}

func (d *SQLDirectory) mailboxOwnersFiltered(extraWhere string, extraArgs []any) (out []MailboxOwner, err error) {
	// #nosec G202 -- extraWhere is supplied internally as a static literal
	q := `
SELECT u.username, u.maildir
  FROM users u JOIN domains d ON u.domain_id = d.id
 WHERE u.maildir <> ''
   AND u.display_type = ?
   AND (u.address_status & ?) = ?
   AND (u.address_status & ?) = 0
   AND d.domain_status = 0` + extraWhere + `
 ORDER BY u.username`
	args := append([]any{dtMailuser, afUserMask, afUserNormal, afDomainMask}, extraArgs...)
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	seen := map[string]bool{}
	for rows.Next() {
		var username, maildir string
		if err := rows.Scan(&username, &maildir); err != nil {
			return nil, err
		}
		path := d.storePath(maildir)
		if seen[path] {
			continue
		}
		seen[path] = true
		out = append(out, MailboxOwner{Address: username, StorePath: path})
	}
	return out, rows.Err()
}

// SharedMailboxes implements SharedMailboxLister: the address and store path of
// every shared mailbox visible to caller (see galScopePredicate): a mailbox user
// (DT_MAILUSER) in an active domain whose address_status carries the shared bit.
// These have no interactive login, so webmail lists the ones the signed-in user
// has been granted access to. The username column is the mailbox's e-mail
// address.
func (d *SQLDirectory) SharedMailboxes(caller string) (out []SharedMailbox, err error) {
	return d.scopedMailboxesQuery(caller, false)
}

// ScopedMailboxes implements ScopedMailboxLister: all active mailbox users in
// caller's GAL scope (virtual shared mailboxes and other users' personal
// mailboxes that may carry delegate or folder grants), excluding caller.
func (d *SQLDirectory) ScopedMailboxes(caller string) (out []SharedMailbox, err error) {
	return d.scopedMailboxesQuery(caller, true)
}

func (d *SQLDirectory) scopedMailboxesQuery(caller string, includeNormal bool) (out []SharedMailbox, err error) {
	scope, ok, err := d.galScope(caller)
	if err != nil || !ok {
		return nil, err
	}
	statusCond := `(u.address_status & ?) = ?`
	args := []any{dtMailuser, afUserMask, afUserSharedMbox, afDomainMask}
	if includeNormal {
		statusCond = `(u.address_status & ?) IN (?, ?)`
		args = []any{dtMailuser, afUserMask, afUserNormal, afUserSharedMbox, afDomainMask}
	}
	canonCaller := strings.ToLower(strings.TrimSpace(caller))
	args = append(args, canonCaller)
	args = append(args, scope...)
	const prefix = `
SELECT u.username, u.maildir
  FROM users u JOIN domains d ON u.domain_id = d.id
 WHERE u.maildir <> ''
   AND u.display_type = ?
   AND `
	q := prefix + statusCond + `
   AND (u.address_status & ?) = 0
   AND d.domain_status = 0
   AND LOWER(u.username) <> ?` + galScopePredicate + `
 ORDER BY u.username`
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var addr, maildir string
		if err := rows.Scan(&addr, &maildir); err != nil {
			return nil, err
		}
		out = append(out, SharedMailbox{Address: addr, StorePath: d.storePath(maildir)})
	}
	return out, rows.Err()
}

// ResolveDisplayNames implements MailboxDisplayNameResolver by fetching
// PR_DISPLAY_NAME for each address in a single parameterized query.
func (d *SQLDirectory) ResolveDisplayNames(addresses []string) (out map[string]string, err error) {
	keys := uniqueLowerAddresses(addresses)
	out = make(map[string]string, len(keys))
	if len(keys) == 0 {
		return out, nil
	}
	placeholders := make([]string, len(keys))
	args := make([]any, 0, len(keys)+1)
	args = append(args, prDisplayName)
	for i := range keys {
		placeholders[i] = "?"
		args = append(args, keys[i])
	}
	// #nosec G202 -- static SQL clause assembly; values are parameterized
	q := `SELECT u.username, dn.propval_str
  FROM users u
  LEFT JOIN user_properties dn ON dn.user_id = u.id AND dn.proptag = ? AND dn.order_id = 1
 WHERE LOWER(u.username) IN (` + strings.Join(placeholders, ",") + `)`
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var addr string
		var name sql.NullString
		if err := rows.Scan(&addr, &name); err != nil {
			return nil, err
		}
		display := addr
		if name.Valid && strings.TrimSpace(name.String) != "" {
			display = strings.TrimSpace(name.String)
		}
		out[strings.ToLower(strings.TrimSpace(addr))] = display
	}
	return out, rows.Err()
}

func uniqueLowerAddresses(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for i := range in {
		k := strings.ToLower(strings.TrimSpace(in[i]))
		if k == "" || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, k)
	}
	return out
}

// SearchGAL implements GAL: a case-insensitive substring match over the
// addresses of the address-book objects visible to caller (see
// galScopePredicate), namely mailbox users with a maildir (DT_MAILUSER) and
// distribution lists (DT_DISTLIST, which have no mailbox), ordered by address and
// capped at limit.
// It returns one entry per object: aliases and altnames are deliberately not
// searched, since inbound alias delivery already works via Resolve and folding
// them in would suggest one person several times. DisplayName is the object's
// PR_DISPLAY_NAME from user_properties, falling back to the address when none is
// set; DisplayType carries the object class (the users.display_type column, not
// joined from user_properties).
func (d *SQLDirectory) SearchGAL(caller, query string, limit int, hide uint32) (out []GALEntry, err error) {
	if limit <= 0 {
		limit = 20
	}
	scope, ok, err := d.galScope(caller)
	if err != nil || !ok {
		return nil, err
	}
	pol, hasABP, err := d.ResolveUserABP(caller)
	if err != nil {
		return nil, err
	}
	sqlLimit := limit
	if hasABP {
		sqlLimit = 50000
	}
	const prDisplayName = 0x3001001F         // PR_DISPLAY_NAME (PtUnicode)
	const prPhoneticDisplayName = 0x8C92001F // PR_EMS_AB_PHONETIC_DISPLAY_NAME (PtUnicode)
	const prOfficeLocation = 0x3A19001F      // PR_OFFICE_LOCATION (PtUnicode)
	// The caller's hide bits are applied on users.hide_mask before the LIMIT, so
	// hidden entries never use up the answer; the raw mask properties are still
	// loaded into HiddenFrom, which the surfaces apply again and the NSPI layer
	// (which passes 0) applies per query. A column that lags its property can
	// therefore only withhold an entry, never show a hidden one.
	const q = `
SELECT u.username, u.display_type, u.maildir, u.homeserver, dn.propval_str, pdn.propval_str, ofc.propval_str, hg.propval_str, hb.propval_str, cap.propval_str, ml.owner, ml.list_type
  FROM users u JOIN domains d ON u.domain_id = d.id
  LEFT JOIN user_properties dn ON dn.user_id = u.id AND dn.proptag = ? AND dn.order_id = 1
  LEFT JOIN user_properties pdn ON pdn.user_id = u.id AND pdn.proptag = ? AND pdn.order_id = 1
  LEFT JOIN user_properties ofc ON ofc.user_id = u.id AND ofc.proptag = ? AND ofc.order_id = 1
  LEFT JOIN user_properties hg ON hg.user_id = u.id AND hg.proptag = ? AND hg.order_id = 1
  LEFT JOIN user_properties hb ON hb.user_id = u.id AND hb.proptag = ? AND hb.order_id = 1
  LEFT JOIN user_properties cap ON cap.user_id = u.id AND cap.proptag = ? AND cap.order_id = 1
  LEFT JOIN mlists ml ON ml.listname = u.username` + galMatchWhere + `
 ORDER BY u.username
 LIMIT ?`
	args := []any{prDisplayName, prPhoneticDisplayName, prOfficeLocation, PropAttrHiddenMask, PropAttrHidden, prRoomCapacity}
	args = append(args, galMatchArgs(query, hide, scope)...)
	args = append(args, sqlLimit)
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		e, err := d.scanGALEntry(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return d.applySearchGALABP(caller, pol, hasABP, limit, out)
}

func (d *SQLDirectory) applySearchGALABP(caller string, pol AddressBookPolicy, hasABP bool, limit int, entries []GALEntry) ([]GALEntry, error) {
	if !hasABP {
		return entries, nil
	}
	out, err := d.filterGALEntriesByABP(caller, pol, entries)
	if err != nil {
		return nil, err
	}
	if len(out) > limit {
		return out[:limit], nil
	}
	return out, nil
}

// scanGALEntry reads one SearchGAL row. A display name falls back to the
// address, and a mailbox path is resolved only for an object that has one.
func (d *SQLDirectory) scanGALEntry(rows *sql.Rows) (GALEntry, error) {
	var addr, maildir string
	var displayType, homeserver int
	var name, phonetic, office, hideMask, hideBool, capStr, ownerStr sql.NullString
	var listType sql.NullInt64
	if err := rows.Scan(&addr, &displayType, &maildir, &homeserver, &name, &phonetic, &office, &hideMask, &hideBool, &capStr, &ownerStr, &listType); err != nil {
		return GALEntry{}, err
	}
	display := addr
	if name.Valid && name.String != "" {
		display = name.String
	}
	var storePath string
	if maildir != "" {
		storePath = d.storePath(maildir)
	}
	capacity, err := parseRoomCapacity(capStr.String)
	if err != nil {
		return GALEntry{}, fmt.Errorf("directory: %s: %w", addr, err)
	}
	return GALEntry{
		DisplayName:         display,
		PhoneticDisplayName: phonetic.String,
		OfficeLocation:      office.String,
		Address:             addr,
		DisplayType:         displayType,
		ListType:            int(listType.Int64),
		HiddenFrom:          hideMaskFromProps(hideMask, hideBool),
		StorePath:           storePath,
		Homeserver:          homeserver,
		Capacity:            capacity,
		Owner:               ownerStr.String,
	}, nil
}

// galMatchWhere selects the address-book objects a GAL query matches: the object
// classes the address book holds, live accounts in live domains, none carrying a
// hide bit the caller honors, whose address contains the query, in the caller's
// scope. SearchGAL and CountGAL share it, so the count is of the same rows the
// search pages through. Its arguments are galMatchArgs.
const galMatchWhere = `
 WHERE u.display_type IN (?, ?, ?, ?, ?)
   AND (u.maildir <> '' OR u.display_type IN (?, ?))
   AND (u.address_status & ?) = ?
   AND (u.address_status & ?) = 0
   AND d.domain_status = 0
   AND (u.hide_mask & ?) = 0
   AND u.username LIKE ? ESCAPE '\\'` + galScopePredicate

// galMatchArgs binds galMatchWhere. LIKE metacharacters in the query are escaped
// so a typed % or _ matches literally; the pattern is a bound parameter, so only
// the ESCAPE clause sits in the SQL text (where '\\' is how MySQL spells a single
// backslash escape character).
func galMatchArgs(query string, hide uint32, scope []any) []any {
	esc := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(strings.ToLower(strings.TrimSpace(query)))
	args := []any{dtMailuser, dtDistlist, dtContact, dtRoom, dtEquipment, // display_type IN
		dtDistlist, dtContact, // maildir-exempt types (no mailbox)
		afUserMask, afUserNormal, afDomainMask, hide, "%" + esc + "%"}
	return append(args, scope...)
}

// CountGAL implements GALCounter: how many address-book objects SearchGAL would
// return for the same caller, query and hide bits with no limit.
func (d *SQLDirectory) CountGAL(caller, query string, hide uint32) (int, error) {
	if _, hasABP, err := d.ResolveUserABP(caller); err != nil {
		return 0, err
	} else if hasABP {
		entries, sErr := d.SearchGAL(caller, query, 50000, hide)
		if sErr != nil {
			return 0, sErr
		}
		return len(entries), nil
	}
	scope, ok, err := d.galScope(caller)
	if err != nil || !ok {
		return 0, err
	}
	const q = `SELECT COUNT(*) FROM users u JOIN domains d ON u.domain_id = d.id` + galMatchWhere
	var n int
	err = d.db.QueryRow(q, galMatchArgs(query, hide, scope)...).Scan(&n)
	return n, err
}

// hideMaskFromProps decodes a user's address-book hide mask from the two property
// columns a query loaded; see HideMask.
func hideMaskFromProps(mask, boolean sql.NullString) uint32 {
	props := map[uint32]string{}
	if mask.Valid {
		props[PropAttrHiddenMask] = mask.String
	}
	if boolean.Valid {
		props[PropAttrHidden] = boolean.String
	}
	return HideMask(props)
}

// The two stored forms of PR_ATTR_HIDDEN, the address-book hide mask.
const (
	PropAttrHiddenMask uint32 = 0x10F40003 // PtLong mask form
	PropAttrHidden     uint32 = 0x10F4000B // PtBoolean legacy form
)

// HideMask decodes a user's address-book hide mask from its stored properties,
// the one decoding every reader uses. The PtLong mask form is parsed base-0 (so
// "0x03" and "3" both work) and wins when present; absent that, the legacy
// boolean form, when truthy, means hidden from the GAL and address lists (mask
// 0x03). An unparsable value reads as visible.
func HideMask(props map[uint32]string) uint32 {
	if s := strings.TrimSpace(props[PropAttrHiddenMask]); s != "" {
		if v, err := strconv.ParseUint(s, 0, 32); err == nil {
			return uint32(v)
		}
	}
	if s, ok := props[PropAttrHidden]; ok {
		if v, err := strconv.ParseUint(strings.TrimSpace(s), 0, 32); err == nil && v != 0 {
			return 0x03
		}
	}
	return 0
}

// DomainInfo is a domain's administrative summary.
type DomainInfo struct {
	ID                  int64
	Name                string
	OrgID               int64
	Status              int
	Homeserver          int
	PlusAddressing      bool
	MTASTSEnabled       bool
	WKDEnabled          bool
	AutocryptEnabled    bool
	HKPEnabled          bool
	DANEEnabled         bool
	LDAPSRVEnabled      bool
	MobileConfigEnabled bool
	ACMEDNSProviderID   *int64
	ACMEWildcard        *bool
}

// ListDomains returns every domain, ordered by name, for the admin API.
func (d *SQLDirectory) ListDomains() (out []DomainInfo, err error) {
	rows, err := d.db.Query(`SELECT id, domainname, org_id, domain_status, homeserver, plus_addressing, mta_sts_enabled, wkd_enabled, autocrypt_enabled, hkp_enabled, dane_enabled, ldap_srv_enabled, mobileconfig_enabled, acme_dns_provider_id, acme_wildcard FROM domains ORDER BY domainname`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var di DomainInfo
		var plusVal, mtaSTSVal, wkdVal, acVal, hkpVal, daneVal, ldapSRVVal, mcVal int
		var acmeProviderID, acmeWildcard sql.NullInt64
		if err := rows.Scan(&di.ID, &di.Name, &di.OrgID, &di.Status, &di.Homeserver, &plusVal, &mtaSTSVal, &wkdVal, &acVal, &hkpVal, &daneVal, &ldapSRVVal, &mcVal, &acmeProviderID, &acmeWildcard); err != nil {
			return nil, err
		}
		di.PlusAddressing = plusVal != 0
		di.MTASTSEnabled = mtaSTSVal != 0
		di.WKDEnabled = wkdVal != 0
		di.AutocryptEnabled = acVal != 0
		di.HKPEnabled = hkpVal != 0
		di.DANEEnabled = daneVal != 0
		di.LDAPSRVEnabled = ldapSRVVal != 0
		di.MobileConfigEnabled = mcVal != 0
		di.ACMEDNSProviderID = nullableInt64Ptr(acmeProviderID)
		di.ACMEWildcard = nullableBoolPtr(acmeWildcard)
		out = append(out, di)
	}
	return out, rows.Err()
}

// UserInfo is a user's administrative summary. LDAP is true when the account is
// LDAP-mastered (its externid is set), so it authenticates against LDAP rather
// than the local hash.
type UserInfo struct {
	ID         int64
	Username   string
	DomainID   int64
	Status     int
	Homeserver int
	LDAP       bool
	LDAPHidden bool
}

// ListUsers returns every user, ordered by name, for the admin API.
func (d *SQLDirectory) ListUsers() (out []UserInfo, err error) {
	return d.listUsersFiltered("")
}

// ListUsersInDomain returns the users of one domain, ordered by name, for the
// per-domain admin views.
func (d *SQLDirectory) ListUsersInDomain(domainID int64) (out []UserInfo, err error) {
	return d.listUsersFiltered("WHERE domain_id = ?", domainID)
}

// ListUsersByHomeserver returns the users assigned to backend nodeID.
func (d *SQLDirectory) ListUsersByHomeserver(nodeID int) (out []UserInfo, err error) {
	return d.listUsersFiltered("WHERE homeserver = ?", nodeID)
}

func (d *SQLDirectory) listUsersFiltered(where string, args ...any) (out []UserInfo, err error) {
	// #nosec G202 -- where is supplied internally as a static literal
	q := `SELECT id, username, domain_id, address_status, homeserver, externid IS NOT NULL, ldap_hidden FROM users ` + where + ` ORDER BY username`
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var ui UserInfo
		var ldap, ldapHidden int
		if err := rows.Scan(&ui.ID, &ui.Username, &ui.DomainID, &ui.Status, &ui.Homeserver, &ldap, &ldapHidden); err != nil {
			return nil, err
		}
		ui.LDAP = ldap != 0
		ui.LDAPHidden = ldapHidden != 0
		out = append(out, ui)
	}
	return out, rows.Err()
}

// CreateDomain inserts a domain and returns its id, creating its homedir on disk.
func (d *SQLDirectory) CreateDomain(domainname, homedir string) (int64, error) {
	if err := ValidateDomain(domainname); err != nil {
		return 0, err
	}
	lowDom := strings.ToLower(domainname)
	if exists, err := domainAliasExists(d.db, lowDom); err != nil {
		return 0, err
	} else if exists {
		return 0, fmt.Errorf("directory: %q already exists as a domain alias", lowDom)
	}
	hs, err := d.DefaultHomeserver()
	if err != nil {
		return 0, err
	}
	res, err := d.db.Exec(
		`INSERT INTO domains (domainname, homedir, org_id, homeserver, domain_status)
		 VALUES (?, ?, 0, ?, 0)`,
		lowDom, homedir, hs)
	if err != nil {
		return 0, err
	}
	if homedir != "" {
		if err := os.MkdirAll(homedir, 0o700); err != nil {
			return 0, err
		}
	}
	domID, lerr := res.LastInsertId()
	if lerr != nil {
		return 0, lerr
	}
	d.EmitWebhookEvent(WebhookEvent{
		EventType:  WebhookEventDirectoryDomainCreated,
		DomainID:   domID,
		DomainName: lowDom,
		Actor:      "directory",
		Data:       map[string]any{"domain_id": domID, "domain": lowDom},
	})
	return domID, nil
}

// DomainDetail is a domain's full administrative record for the detail/edit view.
// Status is domain_status (0 = active, 1 = suspended); MaxUser caps the mailbox
// count (0 = unlimited). The three user counts are derived from the domain's
// users by their address_status nibble and maildir, matching the reference's
// active/inactive/virtual split.
type DomainDetail struct {
	ID                       int64
	Name                     string
	OrgID                    int64
	Status                   int
	Homeserver               int
	Homedir                  string
	MaxUser                  int64
	Title                    string
	Address                  string
	AdminName                string
	Tel                      string
	ActiveUsers              int64
	InactiveUsers            int64
	VirtualUsers             int64
	PlusAddressing           bool
	MTASTSEnabled            bool
	WKDEnabled               bool
	AutocryptEnabled         bool
	HKPEnabled               bool
	DANEEnabled              bool
	LDAPSRVEnabled           bool
	MobileConfigEnabled      bool
	SieveRuleMode            string
	DefaultRetentionPolicyID int64
	ACMEDNSProviderID        *int64
	ACMEWildcard             *bool
	DefaultRelayPriority     *int
}

// DomainUpdate carries the editable fields of a domain. Status is domain_status
// (0 = active, 1 = suspended) and is enforced directly by every authority point;
// the contact fields are descriptive; MaxUser is enforced at user creation.
type DomainUpdate struct {
	Status                   int
	Homeserver               int
	MaxUser                  int64
	Title                    string
	Address                  string
	AdminName                string
	Tel                      string
	PlusAddressing           bool
	MTASTSEnabled            bool
	WKDEnabled               bool
	AutocryptEnabled         bool
	HKPEnabled               bool
	DANEEnabled              bool
	LDAPSRVEnabled           *bool
	MobileConfigEnabled      *bool
	SieveRuleMode            string
	DefaultRetentionPolicyID int64
	ACMEDNSProviderID        *int64
	ACMEWildcard             *bool
	DefaultRelayPriority     *int
}

// GetDomain returns a domain's full record plus its active/inactive/virtual user
// counts, or ok=false when no domain has the id. The counts are derived in the
// same query from each user's address_status nibble and maildir: active = a
// normal mailbox (nibble 0 with a maildir); virtual = a shared mailbox or a row
// with no maildir (lists, contacts); inactive = anything else with a maildir
// (suspended/deleted users).
func (d *SQLDirectory) GetDomain(id int64) (DomainDetail, bool, error) {
	var dd DomainDetail
	var plusVal, mtaSTSVal, wkdVal, acVal, hkpVal, daneVal, ldapSRVVal, mcVal int
	var defaultRetID, acmeProviderID, acmeWildcard, defaultRelayPrio sql.NullInt64
	err := d.db.QueryRow(`
SELECT d.id, d.domainname, d.org_id, d.domain_status, d.homeserver, d.homedir,
       d.max_user, d.title, d.address, d.admin_name, d.tel,
       COALESCE(SUM(CASE WHEN (u.address_status & 15) = 0 AND u.maildir <> '' THEN 1 ELSE 0 END), 0),
       COALESCE(SUM(CASE WHEN (u.address_status & 15) NOT IN (0, 4) AND u.maildir <> '' THEN 1 ELSE 0 END), 0),
       COALESCE(SUM(CASE WHEN (u.address_status & 15) = 4 OR u.maildir = '' THEN 1 ELSE 0 END), 0),
       d.plus_addressing, d.mta_sts_enabled, d.wkd_enabled, d.autocrypt_enabled, d.hkp_enabled, d.dane_enabled, d.ldap_srv_enabled, d.mobileconfig_enabled, d.sieve_rule_mode, d.default_retention_policy_id,
       d.acme_dns_provider_id, d.acme_wildcard, d.default_relay_priority
  FROM domains d LEFT JOIN users u ON u.domain_id = d.id
 WHERE d.id = ?
 GROUP BY d.id`, id).Scan(
		&dd.ID, &dd.Name, &dd.OrgID, &dd.Status, &dd.Homeserver, &dd.Homedir,
		&dd.MaxUser, &dd.Title, &dd.Address, &dd.AdminName, &dd.Tel,
		&dd.ActiveUsers, &dd.InactiveUsers, &dd.VirtualUsers,
		&plusVal, &mtaSTSVal, &wkdVal, &acVal, &hkpVal, &daneVal, &ldapSRVVal, &mcVal, &dd.SieveRuleMode, &defaultRetID,
		&acmeProviderID, &acmeWildcard, &defaultRelayPrio)
	if errors.Is(err, sql.ErrNoRows) {
		return DomainDetail{}, false, nil
	}
	if err != nil {
		return DomainDetail{}, false, err
	}
	dd.PlusAddressing = plusVal != 0
	dd.MTASTSEnabled = mtaSTSVal != 0
	dd.WKDEnabled = wkdVal != 0
	dd.AutocryptEnabled = acVal != 0
	dd.HKPEnabled = hkpVal != 0
	dd.DANEEnabled = daneVal != 0
	dd.LDAPSRVEnabled = ldapSRVVal != 0
	dd.MobileConfigEnabled = mcVal != 0
	dd.DefaultRetentionPolicyID = defaultRetID.Int64
	dd.ACMEDNSProviderID = nullableInt64Ptr(acmeProviderID)
	dd.ACMEWildcard = nullableBoolPtr(acmeWildcard)
	if defaultRelayPrio.Valid {
		v := int(defaultRelayPrio.Int64)
		dd.DefaultRelayPriority = &v
	}
	return dd, true, nil
}

func validateDomainUpdate(u DomainUpdate) error {
	if u.Status != 0 && u.Status != 1 {
		return fmt.Errorf("directory: unknown domain status %d", u.Status)
	}
	if u.Homeserver < 0 || u.Homeserver > 255 {
		return fmt.Errorf("directory: homeserver %d is outside 0..255", u.Homeserver)
	}
	if u.MaxUser < 0 || u.MaxUser > math.MaxUint32 {
		return fmt.Errorf("directory: user limit %d is outside the column range", u.MaxUser)
	}
	if !ValidDomainSieveRuleMode(u.SieveRuleMode) {
		return fmt.Errorf("directory: invalid domain sieve rule mode %q", u.SieveRuleMode)
	}
	return validateDomainRelayPriority(u.DefaultRelayPriority)
}

func validateDomainRelayPriority(p *int) error {
	if p == nil {
		return nil
	}
	if *p < -9 || *p > 9 {
		return fmt.Errorf("directory: default_relay_priority %d must be between -9 and 9", *p)
	}
	return nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// UpdateDomain writes a domain's editable fields, reporting whether the domain
// existed. Setting Status to 1 suspends the domain, login (Authenticate),
// delivery (IsLocalDomain), and the address-book queries all read domain_status
// directly, so the change takes effect with no per-user update. Existence is
// checked first (the UPDATE's affected-row count is 0 for an unchanged row, so it
// cannot distinguish a missing domain from an idempotent write).
func (d *SQLDirectory) UpdateDomain(id int64, u DomainUpdate) (bool, error) {
	if err := validateDomainUpdate(u); err != nil {
		return false, err
	}
	var domName string
	err := d.db.QueryRow(`SELECT domainname FROM domains WHERE id = ?`, id).Scan(&domName)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	plusVal := boolToInt(u.PlusAddressing)
	mtaSTSVal := boolToInt(u.MTASTSEnabled)
	wkdVal := boolToInt(u.WKDEnabled)
	acVal := boolToInt(u.AutocryptEnabled)
	hkpVal := boolToInt(u.HKPEnabled)
	daneVal := boolToInt(u.DANEEnabled)
	var ldapSRVVal sql.NullInt64
	if u.LDAPSRVEnabled != nil {
		ldapSRVVal = sql.NullInt64{Int64: int64(boolToInt(*u.LDAPSRVEnabled)), Valid: true}
	}
	var mcVal sql.NullInt64
	if u.MobileConfigEnabled != nil {
		mcVal = sql.NullInt64{Int64: int64(boolToInt(*u.MobileConfigEnabled)), Valid: true}
	}
	var defaultRelayPrio sql.NullInt64
	if u.DefaultRelayPriority != nil {
		defaultRelayPrio = sql.NullInt64{Int64: int64(*u.DefaultRelayPriority), Valid: true}
	}
	res, execErr := d.db.Exec(
		`UPDATE domains SET domain_status = ?, homeserver = ?, max_user = ?, title = ?, address = ?, admin_name = ?, tel = ?, plus_addressing = ?, mta_sts_enabled = ?, wkd_enabled = ?, autocrypt_enabled = ?, hkp_enabled = ?, dane_enabled = ?, ldap_srv_enabled = COALESCE(?, ldap_srv_enabled), mobileconfig_enabled = COALESCE(?, mobileconfig_enabled), sieve_rule_mode = ?, default_relay_priority = ?
		  WHERE id = ?`,
		u.Status, u.Homeserver, u.MaxUser, u.Title, u.Address, u.AdminName, u.Tel, plusVal, mtaSTSVal, wkdVal, acVal, hkpVal, daneVal, ldapSRVVal, mcVal, strings.TrimSpace(u.SieveRuleMode), defaultRelayPrio, id)
	if execErr != nil {
		return false, execErr
	}
	if res == nil {
		return true, nil
	}
	d.EmitWebhookEvent(WebhookEvent{
		EventType:  WebhookEventDirectoryDomainUpdated,
		DomainID:   id,
		DomainName: strings.ToLower(strings.TrimSpace(domName)),
		Actor:      "directory",
		Data:       map[string]any{"domain_id": id, "domain": domName, "status": u.Status, "homeserver": u.Homeserver, "max_user": u.MaxUser},
	})
	return true, nil
}

// CreateUser inserts a mailbox user (username is its e-mail address) with a
// freshly crypt(3)-hashed password and the given maildir, creating the maildir
// on disk. The user's domain must already exist.
func (d *SQLDirectory) CreateUser(username, password, maildir string) (id int64, err error) {
	username = strings.ToLower(strings.TrimSpace(username))
	domainID, domainTitle, domainHomeserver, err := d.domainWithRoom(username)
	if err != nil {
		return 0, err
	}
	if err := d.checkNewPassword(password); err != nil {
		return 0, err
	}
	hash, ntHash, err := d.hashUserCredentials(password)
	if err != nil {
		return 0, err
	}
	return d.insertUserTx(username, hash, ntHash, maildir, domainID, domainTitle, domainHomeserver)
}

func (d *SQLDirectory) insertUserTx(username, hash, ntHash, maildir string, domainID int64, domainTitle string, domainHomeserver int) (id int64, err error) {
	tx, err := d.db.Begin()
	if err != nil {
		return 0, err
	}
	defer rollbackTx(tx, &err)
	if err := checkAddressUnclaimed(tx, username); err != nil {
		return 0, err
	}
	if err := checkOrgUserSeatTx(tx, domainID, 1, 0); err != nil {
		return 0, err
	}
	res, err := tx.Exec(
		`INSERT INTO users
		   (username, password, nt_hash, domain_id, homeserver, maildir, lang, timezone, privilege_bits, address_status, display_type, valid_since)
		 VALUES (?, ?, ?, ?, ?, ?, '', '', ?, 0, 0, ?)`,
		username, hash, ntHash, domainID, domainHomeserver, maildir, privIMAPPOP3|privSMTP, time.Now().Unix())
	if err != nil {
		return 0, err
	}
	id, err = res.LastInsertId()
	if err != nil {
		return 0, err
	}
	if err := writeInitialDomainCompany(tx, id, domainTitle); err != nil {
		return 0, err
	}
	if err := d.provisionForNode(domainHomeserver, maildir); err != nil {
		return 0, err
	}
	return id, d.finishCreateUser(tx, id, username, domainID, domainHomeserver)
}

func (d *SQLDirectory) finishCreateUser(tx *sql.Tx, userID int64, username string, domainID int64, domainHomeserver int) error {
	if err := tx.Commit(); err != nil {
		return err
	}
	d.EmitWebhookEvent(WebhookEvent{
		EventType:  WebhookEventDirectoryUserCreated,
		DomainID:   domainID,
		DomainName: domainFromEmail(username),
		Actor:      "directory",
		Data:       map[string]any{"user_id": userID, "user": username, "homeserver": domainHomeserver},
	})
	return nil
}

func writeInitialDomainCompany(tx *sql.Tx, id int64, domainTitle string) error {
	if title := strings.TrimSpace(domainTitle); title != "" {
		return writeUserProperties(tx, id, map[uint32]string{PropCompanyName: title})
	}
	return nil
}

// provisionMailbox creates an account's mailbox with its standard folders, so the
// account is usable the moment it exists rather than after its first delivery or
// sign-in. Account creation calls it inside the transaction that inserts the
// account, so a mailbox that cannot be made leaves no account behind. An empty
// maildir (an account with no mailbox) creates nothing.
func provisionMailbox(maildir string) error {
	if maildir == "" {
		return nil
	}
	st, err := objectstore.Open(maildir)
	if err != nil {
		return fmt.Errorf("directory: create the mailbox: %w", err)
	}
	if err := st.Close(); err != nil {
		return err
	}
	return fixMailboxOwnership(maildir)
}

// fixMailboxOwnership ensures a mailbox provisioned by root inherits the UID
// and GID of its parent directory so service daemons running under an
// unprivileged account can access the mailbox.
func fixMailboxOwnership(path string) error {
	objectstore.FixStoreOwnership(path)
	return nil
}

// domainWithRoom validates an address and resolves the domain it belongs to,
// returning its ID and configured title, refusing when that domain has reached
// its mailbox cap.
func (d *SQLDirectory) domainWithRoom(username string) (int64, string, int, error) {
	at := strings.LastIndexByte(username, '@')
	if at <= 0 {
		return 0, "", 0, errors.New("directory: username must be an email address")
	}
	if err := ValidateAddress(username); err != nil {
		return 0, "", 0, err
	}
	domain := username[at+1:]
	var domainID, maxUser int64
	var title string
	var homeserver int
	err := d.db.QueryRow(`SELECT id, max_user, title, homeserver FROM domains WHERE domainname = ?`, domain).Scan(&domainID, &maxUser, &title, &homeserver)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", 0, fmt.Errorf("directory: domain %q not found", domain)
	}
	if err != nil {
		return 0, "", 0, err
	}
	// Enforce the domain's mailbox cap (0 = unlimited). The count is every user
	// row in the domain, matching the reference, so distribution lists count too.
	if maxUser <= 0 {
		return domainID, title, homeserver, nil
	}
	var count int64
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM users WHERE domain_id = ?`, domainID).Scan(&count); err != nil {
		return 0, "", 0, err
	}
	if count >= maxUser {
		return 0, "", 0, fmt.Errorf("directory: domain %q has reached its user limit of %d", domain, maxUser)
	}
	return domainID, title, homeserver, nil
}

// SetPassword replaces a user's local password hash, reporting whether the user
// existed. For an LDAP-mastered account the stored hash is inert (authentication
// goes to LDAP), but it is updated regardless.
func (d *SQLDirectory) SetPassword(username, password string) (bool, error) {
	if err := d.checkNewPassword(password); err != nil {
		return false, err
	}
	changed, err := d.storePassword(username, password)
	if err == nil && changed {
		d.emitUserPasswordWebhook(username)
	}
	return changed, err
}

func (d *SQLDirectory) emitUserPasswordWebhook(username string) {
	low := strings.ToLower(strings.TrimSpace(username))
	var domID int64
	if err := d.db.QueryRow(`SELECT domain_id FROM users WHERE username = ?`, low).Scan(&domID); err != nil {
		domID = 0
	}
	d.EmitWebhookEvent(WebhookEvent{
		EventType:  WebhookEventDirectoryUserPasswordChange,
		DomainID:   domID,
		DomainName: domainFromEmail(low),
		Actor:      "directory",
		Data:       map[string]any{"user": low},
	})
}

func domainFromEmail(email string) string {
	_, dom, ok := strings.Cut(strings.ToLower(strings.TrimSpace(email)), "@")
	if !ok {
		return ""
	}
	return dom
}

// storePassword writes a password hash with no policy check. Only the sign-in
// re-hash uses it directly: the password there is the one the account already
// has, and refusing it would leave a short password at the old work factor.
func (d *SQLDirectory) storePassword(username, password string) (bool, error) {
	hash, err := sqlCryptNewHash(password)
	if err != nil {
		return false, err
	}
	ntHash, err := d.wrapNTHash(wrapUserNTHash, password)
	if err != nil {
		return false, err
	}
	res, err := d.db.Exec(`UPDATE users SET password = ?, nt_hash = ? WHERE username = ?`,
		hash, ntHash, strings.ToLower(strings.TrimSpace(username)))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// SetUserLocale persists a user's IANA timezone and language locale, the
// webmail-editable subset of their directory record, leaving every other column
// untouched. It reports whether a matching row was updated.
func (d *SQLDirectory) SetUserLocale(username, timezone, lang string) (bool, error) {
	if !ValidPrefs(UserPrefsUpdate{Lang: &lang, Timezone: &timezone}) {
		return false, ErrInvalidPref
	}
	res, err := d.db.Exec(`UPDATE users SET timezone = ?, lang = ? WHERE username = ?`,
		timezone, lang, strings.ToLower(strings.TrimSpace(username)))
	if err != nil {
		return false, err
	}
	return d.updateFound(res, userExistsQuery, strings.ToLower(strings.TrimSpace(username)))
}

// userExistsQuery and the queries beside it confirm a row an UPDATE matched but
// did not change.
const (
	userExistsQuery   = `SELECT 1 FROM users WHERE username = ?`
	orgExistsQuery    = `SELECT 1 FROM orgs WHERE id = ?`
	domainExistsQuery = `SELECT 1 FROM domains WHERE id = ?`
	// domainNameExistsQuery confirms a domain addressed by its name.
	domainNameExistsQuery = `SELECT 1 FROM domains WHERE domainname = ?`
)

// updateFound reports whether an UPDATE found its row. MariaDB counts only the
// rows a statement changed, so an update that writes the values a row already
// holds affects none; existsQuery, run with arg, tells that case apart from a
// missing row.
func (d *SQLDirectory) updateFound(res sql.Result, existsQuery string, arg any) (bool, error) {
	n, err := res.RowsAffected()
	if err != nil || n > 0 {
		return n > 0, err
	}
	var one int
	err = d.db.QueryRow(existsQuery, arg).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// RequirePasswordChange sets or clears the must-change-password flag. An admin
// reset sets it (required=true) to force a change on next login; the user clears
// it (required=false) by changing their own password. Reports whether a matching
// row was updated.
func (d *SQLDirectory) RequirePasswordChange(username string, required bool) (bool, error) {
	v := 0
	if required {
		v = 1
	}
	res, err := d.db.Exec(`UPDATE users SET must_change_password = ? WHERE username = ?`,
		v, strings.ToLower(strings.TrimSpace(username)))
	if err != nil {
		return false, err
	}
	return d.updateFound(res, userExistsQuery, strings.ToLower(strings.TrimSpace(username)))
}

// UserDetail is a user's full administrative record for the detail/edit view.
// Status is the user-status nibble of address_status (the domain-status bits,
// 0x30, are kept separate); LDAP is true when the account is LDAP-mastered.
type UserDetail struct {
	ID          int64
	Username    string
	DomainID    int64
	Status      int
	Lang        string
	Timezone    string
	DisplayType int
	Homeserver  int
	Maildir     string
	POP3IMAP    bool
	SMTP        bool
	ChgPasswd   bool
	Web         bool
	EAS         bool
	DAV         bool
	Sieve       bool
	JMAP        bool
	LDAP        bool
	// MustChangePassword is set by an admin password reset; the user must change
	// their password on next login until they clear it by changing it themselves.
	MustChangePassword   bool
	ArchiveEnabled       bool
	ArchiveGUID          string
	ArchiveMaildir       string
	ArchiveName          string
	ArchiveQuotaKB       int64
	RetentionPolicyID    int64
	RetentionHold        bool
	RetentionHoldComment string
	CustomMailTip        string `json:"custom_mail_tip,omitempty"`
}

// GetUser returns one user's administrative record, ok=false when no user has
// that username.
func (d *SQLDirectory) GetUser(username string) (UserDetail, bool, error) {
	username = strings.ToLower(strings.TrimSpace(username))
	var u UserDetail
	var addrStatus int
	var priv uint32
	var externid []byte
	var mustChange, archEnabled, retHold int
	var retPolicyID sql.NullInt64
	err := d.db.QueryRow(
		`SELECT id, username, domain_id, address_status, lang, timezone, privilege_bits, display_type, homeserver, maildir, externid, must_change_password,
		        archive_enabled, archive_guid, archive_maildir, archive_name, archive_quota_kb,
		        retention_policy_id, retention_hold, retention_hold_comment, custom_mail_tip
		   FROM users WHERE username = ?`, username).
		Scan(&u.ID, &u.Username, &u.DomainID, &addrStatus, &u.Lang, &u.Timezone, &priv, &u.DisplayType, &u.Homeserver, &u.Maildir, &externid, &mustChange,
			&archEnabled, &u.ArchiveGUID, &u.ArchiveMaildir, &u.ArchiveName, &u.ArchiveQuotaKB,
			&retPolicyID, &retHold, &u.RetentionHoldComment, &u.CustomMailTip)
	if errors.Is(err, sql.ErrNoRows) {
		return UserDetail{}, false, nil
	}
	if err != nil {
		return UserDetail{}, false, err
	}
	u.Status = addrStatus & 0x0F
	sp := privilegesFromBits(priv)
	u.POP3IMAP, u.SMTP, u.ChgPasswd = sp.POP3IMAP, sp.SMTP, sp.ChgPasswd
	u.Web, u.EAS, u.DAV, u.Sieve, u.JMAP = sp.Web, sp.EAS, sp.DAV, sp.Sieve, sp.JMAP
	u.LDAP = externid != nil
	u.MustChangePassword = mustChange != 0
	u.ArchiveEnabled = archEnabled != 0
	u.RetentionPolicyID = retPolicyID.Int64
	u.RetentionHold = retHold != 0
	return u, true, nil
}

// IsLDAPUser implements LDAPIdentitySource: a user is LDAP/AD-backed when their
// record carries an external id. Such an account authenticates against the external
// directory, so its password must not be changed in the local store.
func (d *SQLDirectory) IsLDAPUser(user string) (bool, error) {
	u, ok, err := d.GetUser(user)
	if err != nil || !ok {
		return false, err
	}
	return u.LDAP, nil
}

// CanonicalLogin implements CanonicalResolver: it resolves an address to the
// primary username a session authenticates as, case-folding the input via GetUser.
// ok is false for an unknown user or an address that is only an alias/altname
// (GetUser matches the users table by primary username, so an alias does not
// resolve), exactly the inputs a folder grant must reject rather than store under
// a name no session will match.
func (d *SQLDirectory) CanonicalLogin(address string) (string, bool) {
	u, ok, err := d.GetUser(address)
	if err != nil || !ok {
		return "", false
	}
	return u.Username, true
}

// privilegesFromBits decodes the privilege_bits column. POP3/IMAP, SMTP and
// CHGPASSWD are plain bits; WEB/EAS/DAV follow the DETAIL1 opt-out convention, so
// they read as granted unless DETAIL1 is set and the service's own bit is clear.
func privilegesFromBits(priv uint32) ServicePrivileges {
	return ServicePrivileges{
		POP3IMAP:  priv&privIMAPPOP3 != 0,
		SMTP:      priv&privSMTP != 0,
		ChgPasswd: priv&privChgPasswd != 0,
		Web:       priv&(privWeb|privDetail1) != privDetail1,
		EAS:       priv&(privEAS|privDetail1) != privDetail1,
		DAV:       priv&(privDAV|privDetail1) != privDetail1,
		Sieve:     priv&(privSieve|privDetail1) != privDetail1,
		JMAP:      priv&(privJMAP|privDetail1) != privDetail1,
	}
}

// CanonicalAccount resolves a login (primary username, alias, altname, or active
// domain-alias mirror) to the account's primary username. Unlike CanonicalLogin,
// which stays strict for ACL grants, this backs interactive login normalization.
func (d *SQLDirectory) CanonicalAccount(login string) (string, bool) {
	row, ok, err := d.resolve(strings.ToLower(strings.TrimSpace(login)))
	if err != nil || !ok {
		return "", false
	}
	var username string
	if qErr := d.db.QueryRow(`SELECT username FROM users WHERE id = ?`, row.id).Scan(&username); qErr != nil {
		return "", false
	}
	return username, true
}

// Privileges reports a user's permitted login services, derived from
// privilege_bits; ok is false when no user resolves from that login.
func (d *SQLDirectory) Privileges(user string) (ServicePrivileges, bool) {
	u, ok, err := d.GetUser(user)
	if err != nil {
		d.warn("directory.privileges.fail", err, logging.Fields{"user": user})
		return ServicePrivileges{}, false
	}
	if ok {
		return ServicePrivileges{
			POP3IMAP:  u.POP3IMAP,
			SMTP:      u.SMTP,
			ChgPasswd: u.ChgPasswd,
			Web:       u.Web,
			EAS:       u.EAS,
			DAV:       u.DAV,
			Sieve:     u.Sieve,
			JMAP:      u.JMAP,
		}, true
	}
	row, found, rErr := d.resolve(strings.ToLower(strings.TrimSpace(user)))
	if rErr != nil {
		d.warn("directory.privileges.fail", rErr, logging.Fields{"user": user})
		return ServicePrivileges{}, false
	}
	if !found {
		return ServicePrivileges{}, false
	}
	var priv uint32
	if qErr := d.db.QueryRow(`SELECT privilege_bits FROM users WHERE id = ?`, row.id).Scan(&priv); qErr != nil {
		d.warn("directory.privileges.fail", qErr, logging.Fields{"user": user})
		return ServicePrivileges{}, false
	}
	return privilegesFromBits(priv), true
}

// UserUpdate is the editable subset of a user's record. Identity fields
// (username, domain, maildir, externid) are not editable here. Updating replaces
// the whole subset.
type UserUpdate struct {
	Status        int
	Lang          string
	Timezone      string
	DisplayType   int
	Homeserver    int
	POP3IMAP      bool
	SMTP          bool
	ChgPasswd     bool
	Web           bool
	EAS           bool
	DAV           bool
	Sieve         bool
	JMAP          bool
	CustomMailTip string
}

// UpdateUser writes the editable subset of a user's record, reporting whether the
// user existed. The user-status nibble is replaced while the domain-status bits
// (0x30) are preserved in SQL; privilege bits beyond the two hermEX defines are
// likewise preserved.
func (d *SQLDirectory) UpdateUser(username string, u UserUpdate) (bool, error) {
	username = strings.ToLower(strings.TrimSpace(username))
	if err := validUserKind(u.Status, u.DisplayType); err != nil {
		return false, err
	}
	if u.Homeserver < 0 || u.Homeserver > 255 { // users.homeserver is TINYINT UNSIGNED
		return false, fmt.Errorf("directory: home server %d is outside 0..255", u.Homeserver)
	}
	tip, err := ValidateCustomMailTip(u.CustomMailTip)
	if err != nil {
		return false, err
	}
	found, err := d.execUpdateUserTx(username, u, tip)
	if err != nil || !found {
		return found, err
	}
	return true, nil
}

func (d *SQLDirectory) execUpdateUserTx(username string, u UserUpdate, tip string) (found bool, err error) {
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer rollbackTx(tx, &err)
	var id, domID int64
	var curStatus, curDisplayType int
	err = tx.QueryRow(`SELECT id, domain_id, address_status, display_type FROM users WHERE username = ? FOR UPDATE`, username).
		Scan(&id, &domID, &curStatus, &curDisplayType)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := checkUserSeatTransitionTx(tx, domID, curStatus, curDisplayType, u.Status, u.DisplayType); err != nil {
		return false, err
	}
	if _, err = tx.Exec(
		`UPDATE users SET
		   address_status = (address_status & 0x30) | ?,
		   lang = ?, timezone = ?, display_type = ?, homeserver = ?,
		   privilege_bits = (privilege_bits & ?) | ?,
		   custom_mail_tip = ?
		 WHERE username = ?`,
		u.Status&0x0F, u.Lang, u.Timezone, u.DisplayType, u.Homeserver,
		^uint64(managedPrivileges), privilegeBitsFor(u), tip, username); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	d.EmitWebhookEvent(WebhookEvent{
		EventType:  WebhookEventDirectoryUserUpdated,
		DomainID:   domID,
		DomainName: domainFromEmail(username),
		Actor:      "directory",
		Data:       map[string]any{"user_id": id, "user": username, "status": u.Status, "homeserver": u.Homeserver},
	})
	return true, nil
}

func checkUserSeatTransitionTx(tx *sql.Tx, domID int64, oldStatus, oldType, newStatus, newType int) error {
	oldUsers, oldShared := seatCountsForUser(oldStatus, oldType)
	newUsers, newShared := seatCountsForUser(newStatus, newType)
	addUsers := max(int64(0), newUsers-oldUsers)
	addShared := max(int64(0), newShared-oldShared)
	return checkOrgUserSeatTx(tx, domID, addUsers, addShared)
}

// validUserKind refuses a status other than normal, suspended or shared and a
// display type other than a mailbox user, room or equipment. The status was masked
// into any of sixteen values, and a display type of a list or a contact turned a
// mailbox into an object every login and delivery path treats differently.
func validUserKind(status, displayType int) error {
	switch status {
	case afUserNormal, afUserSuspended, afUserSharedMbox:
	default:
		return fmt.Errorf("directory: unknown account status %d", status)
	}
	switch displayType {
	case dtMailuser, dtRoom, dtEquipment:
	default:
		return fmt.Errorf("directory: unknown account type %d", displayType)
	}
	return nil
}

// managedPrivileges is the set of privilege_bits the admin update owns; UpdateUser
// clears exactly these before writing the new value, preserving the reference's
// other bits (Chat/Video/Files/Archive/PubAddr) untouched.
const managedPrivileges = privIMAPPOP3 | privSMTP | privChgPasswd | privDetail1 | privWeb | privEAS | privDAV | privSieve | privJMAP

// privilegeBitsFor builds the managed privilege_bits for an update: POP3/IMAP,
// SMTP and CHGPASSWD as plain bits, and WEB/EAS/DAV/Sieve/JMAP under DETAIL1
// (always set so the explicit service bits are honored). It is the inverse of
// privilegesFromBits over the managed bits.
func privilegeBitsFor(u UserUpdate) uint64 {
	var priv uint64
	if u.POP3IMAP {
		priv |= privIMAPPOP3
	}
	if u.SMTP {
		priv |= privSMTP
	}
	if u.ChgPasswd {
		priv |= privChgPasswd
	}
	priv |= privDetail1
	if u.Web {
		priv |= privWeb
	}
	if u.EAS {
		priv |= privEAS
	}
	if u.DAV {
		priv |= privDAV
	}
	if u.Sieve {
		priv |= privSieve
	}
	if u.JMAP {
		priv |= privJMAP
	}
	return priv
}

// DeleteUser removes a user and its dependent rows, reporting whether the user
// existed. altnames and admin_roles cascade via their foreign keys; aliases have
// no FK (mainname is a plain string), so they are deleted explicitly, otherwise
// an orphaned alias would keep its UNIQUE address and block re-creating it. When
// deleteFiles is set the maildir is removed from disk after the row is gone.
func (d *SQLDirectory) DeleteUser(username string, deleteFiles bool) (bool, error) {
	username = strings.ToLower(strings.TrimSpace(username))
	var maildir, archiveMaildir string
	var homeserver int
	var domID int64
	err := d.db.QueryRow(`SELECT maildir, archive_maildir, homeserver, domain_id FROM users WHERE username = ?`, username).Scan(&maildir, &archiveMaildir, &homeserver, &domID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	held, err := d.IsMailboxUnderLitigationHold(username, time.Now())
	if err != nil {
		return false, err
	}
	if held {
		return false, fmt.Errorf("%w: cannot delete user %s", ErrLitigationHoldActive, username)
	}
	if err := d.deleteUserRows(username); err != nil {
		return false, err
	}
	d.cleanupDeletedUserFiles(username, homeserver, deleteFiles, maildir, archiveMaildir)
	d.EmitWebhookEvent(WebhookEvent{
		EventType:  WebhookEventDirectoryUserDeleted,
		DomainID:   domID,
		DomainName: domainFromEmail(username),
		Actor:      "directory",
		Data:       map[string]any{"user": username, "delete_files": deleteFiles},
	})
	return true, nil
}

func (d *SQLDirectory) cleanupDeletedUserFiles(username string, homeserver int, deleteFiles bool, maildir, archiveMaildir string) {
	if !deleteFiles {
		return
	}
	for _, md := range []string{maildir, archiveMaildir} {
		if md == "" {
			continue
		}
		if err := d.removeMaildirForNode(homeserver, md); err != nil {
			d.warn("directory.maildir_remove.fail", err, logging.Fields{"user": username, "node_id": homeserver, "dir": md})
		}
	}
}

// deleteUserRows removes, in one transaction, the user row and every row keyed
// to it by address rather than by a foreign key.
func (d *SQLDirectory) deleteUserRows(username string) (err error) {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	statements := []string{
		`DELETE FROM aliases WHERE mainname = ?`,
		// forwards.username is a plain string with no FK, so the row is removed
		// explicitly.
		`DELETE FROM forwards WHERE username = ?`,
		`DELETE FROM expiring_grants WHERE owner_username = ?`,
		// fetchmail.mailbox is likewise a plain string; removing the entries
		// cascades their fetchmail_seen rows.
		`DELETE FROM fetchmail WHERE mailbox = ?`,
		`DELETE FROM jmap_push_subscriptions WHERE username = ?`,
		// domains.catchall_user_id carries no FK, so clear it here; a domain left
		// pointing at a deleted account would offer it in the panel.
		`UPDATE domains SET catchall_user_id = NULL
		   WHERE catchall_user_id = (SELECT id FROM users WHERE username = ?)`,
		`DELETE FROM litigation_holds
		  WHERE target_type = 'user' AND target_id = (SELECT id FROM users WHERE username = ?)`,
		// Last: the user row, whose foreign keys carry away everything keyed to it.
		`DELETE FROM users WHERE username = ?`,
	}
	for _, q := range statements {
		if _, err := tx.Exec(q, username); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListAltnames returns a user's alternative login names, ordered, for the admin
// detail view; an unknown user simply has none.
func (d *SQLDirectory) ListAltnames(username string) (out []string, err error) {
	rows, err := d.db.Query(
		`SELECT a.altname FROM altnames a JOIN users u ON a.user_id = u.id
		 WHERE u.username = ? ORDER BY a.altname`,
		strings.ToLower(strings.TrimSpace(username)))
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// cleanAltnames lowercases and trims altnames, dropping blanks and repeats while
// keeping the first-seen order.
func cleanAltnames(altnames []string) []string {
	seen := map[string]bool{}
	var clean []string
	for _, a := range altnames {
		a = strings.ToLower(strings.TrimSpace(a))
		if a == "" || seen[a] {
			continue
		}
		seen[a] = true
		clean = append(clean, a)
	}
	return clean
}

// SetAltnames replaces a user's alternative login names with the given set
// (lowercased, trimmed, de-duplicated, blanks dropped), reporting whether the
// user existed. The replace runs in one transaction; the altname UNIQUE key
// rejects a name already taken by another account, rolling the change back.
func (d *SQLDirectory) SetAltnames(username string, altnames []string) (existed bool, err error) {
	username = strings.ToLower(strings.TrimSpace(username))
	var id int64
	err = d.db.QueryRow(`SELECT id FROM users WHERE username = ?`, username).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	clean := cleanAltnames(altnames)
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer rollbackTx(tx, &err)
	if _, err := tx.Exec(`DELETE FROM altnames WHERE user_id = ?`, id); err != nil {
		return false, err
	}
	for _, a := range clean {
		// An altname is a resolution key like an alias, so one equal to an account
		// or an alias leaves both ambiguous and both unreachable. The user's own
		// altnames were deleted above, so re-saving the same set still passes.
		if err := checkAliasFree(tx, a); err != nil {
			return false, err
		}
		if err := checkAltnameInOrg(tx, a, username); err != nil {
			return false, err
		}
		if _, err := tx.Exec(`INSERT INTO altnames (user_id, altname) VALUES (?, ?)`, id, a); err != nil {
			return false, err
		}
	}
	return true, tx.Commit()
}

// ListAliasesFor returns the e-mail aliases that deliver to a user (the aliases
// whose mainname is the user), ordered, for the admin detail view.
func (d *SQLDirectory) ListAliasesFor(username string) (out []string, err error) {
	rows, err := d.db.Query(
		`SELECT aliasname FROM aliases WHERE mainname = ? AND (expires_at = 0 OR expires_at > ?) ORDER BY aliasname`,
		strings.ToLower(strings.TrimSpace(username)), time.Now().Unix())
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// SetAliasesFor replaces the e-mail aliases delivering to a user with the given
// set (lowercased, trimmed, de-duplicated, blanks dropped), reporting whether the
// user existed. The replace runs in one transaction; the aliasname UNIQUE key
// rejects an address already in use, rolling the change back.
func (d *SQLDirectory) SetAliasesFor(username string, aliases []string) (bool, error) {
	res, err := d.replaceAliases(username, aliases, checkAlias, false)
	return res.found, err
}

// SyncAliasesFor replaces a user's aliases the way SetAliasesFor does, but skips an address
// the checks reject instead of failing the whole set, and returns the skipped ones for the
// caller to report. The LDAP downsync uses it: a directory listing one address that is not
// in a local domain, or that already belongs to another account, must not cost the account
// every other alias it publishes.
//
// The directory it reads belongs to one customer, so an address it publishes must also lie
// in the account's own organization (checkAliasInOrg): an alias in another customer's
// domain would take that customer's mail and let the account send under the address.
func (d *SQLDirectory) SyncAliasesFor(username string, aliases []string) ([]string, bool, error) {
	res, err := d.replaceAliases(username, aliases, checkAlias, true)
	return res.skipped, res.found, err
}

type aliasReplaceResult struct {
	skipped []string
	found   bool
}

// replaceAliases is the shared body: it clears the user's aliases and re-inserts the given
// set inside one transaction, each address passing check. skipRejected decides what a failed
// check does, abort the whole replace or skip that one address.
func (d *SQLDirectory) replaceAliases(username string, aliases []string, check func(rowQuerier, string, string) error,
	skipRejected bool) (res aliasReplaceResult, err error) {
	username = strings.ToLower(strings.TrimSpace(username))
	var id int64
	err = d.db.QueryRow(`SELECT id FROM users WHERE username = ?`, username).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return aliasReplaceResult{}, nil
	}
	if err != nil {
		return aliasReplaceResult{}, err
	}
	tx, err := d.db.Begin()
	if err != nil {
		return aliasReplaceResult{}, err
	}
	defer rollbackTx(tx, &err)
	// Clear first, then validate: the user's current aliases are being replaced,
	// so they must not count as collisions against themselves.
	// Preserve valid_since timestamps for kept aliases so RFC 7293 continuous
	// ownership does not reset when an unrelated alias is added or removed.
	prevSince, err := existingAliasValidSinceTx(tx, username)
	if err != nil {
		return aliasReplaceResult{}, err
	}
	if _, err := tx.Exec(`DELETE FROM aliases WHERE mainname = ?`, username); err != nil {
		return aliasReplaceResult{}, err
	}
	skipped, err := insertAliasesTx(tx, username, aliases, prevSince, check, skipRejected)
	if err != nil {
		return aliasReplaceResult{}, err
	}
	res.skipped = skipped
	res.found = true
	return res, tx.Commit()
}

func insertAliasesTx(tx *sql.Tx, username string, aliases []string, prevSince map[string]int64, check func(rowQuerier, string, string) error, skipRejected bool) ([]string, error) {
	now := time.Now().Unix()
	var skipped []string
	for _, a := range normalizedAliases(aliases) {
		if err := check(tx, a, username); err != nil {
			if !skipRejected {
				return nil, err
			}
			skipped = append(skipped, a)
			continue
		}
		vs := now
		if prev, kept := prevSince[a]; kept {
			vs = prev
		}
		if _, err := tx.Exec(`INSERT INTO aliases (aliasname, mainname, valid_since) VALUES (?, ?, ?)`, a, username, vs); err != nil {
			return nil, err
		}
	}
	return skipped, nil
}

func existingAliasValidSinceTx(tx *sql.Tx, username string) (out map[string]int64, err error) {
	out = map[string]int64{}
	rows, err := tx.Query(`SELECT aliasname, valid_since FROM aliases WHERE mainname = ?`, username)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var name string
		var vs int64
		if serr := rows.Scan(&name, &vs); serr != nil {
			return nil, serr
		}
		out[strings.ToLower(strings.TrimSpace(name))] = vs
	}
	return out, rows.Err()
}

// normalizedAliases lowercases and trims the requested aliases, dropping empties
// and repeats so one address is never inserted twice.
func normalizedAliases(aliases []string) []string {
	seen := map[string]bool{}
	var clean []string
	for _, a := range aliases {
		a = strings.ToLower(strings.TrimSpace(a))
		if a == "" || seen[a] {
			continue
		}
		seen[a] = true
		clean = append(clean, a)
	}
	return clean
}

// GetForward implements Forwarder: it returns the forward directive of the user the
// address resolves to (its canonical username, an alias, or an altname), or ok=false
// when no forward is set. The lookup is canonical so a forward configured on the
// account applies regardless of which receiving address the mail arrived at, keying
// on the raw alias would let mail to an alias bypass the forward.
func (d *SQLDirectory) GetForward(address string) (ForwardInfo, bool, error) {
	addr := strings.ToLower(strings.TrimSpace(address))
	var fi ForwardInfo
	err := d.db.QueryRow(`
SELECT f.forward_type, f.destination, f.expires_at, f.note, f.created_by, f.updated_at FROM forwards f
 WHERE f.username = (
   SELECT u.username FROM users u WHERE u.username = ?
   UNION SELECT u.username FROM users u JOIN altnames a ON a.user_id = u.id WHERE a.altname = ?
   UNION SELECT u.username FROM users u JOIN aliases al ON al.mainname = u.username WHERE al.aliasname = ? AND (al.expires_at = 0 OR al.expires_at > ?)
   LIMIT 1)`, addr, addr, addr, time.Now().Unix()).Scan(&fi.Type, &fi.Destination, &fi.ExpiresAt, &fi.Note, &fi.CreatedBy, &fi.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		if rewritten, ok, rErr := d.rewriteDomainAlias(addr); rErr == nil && ok {
			return d.GetForward(rewritten)
		}
		sub := subaddress.Parse(addr)
		if sub.OK && d.PlusAddressingEnabled(AddressDomain(addr)) {
			return d.GetForward(sub.Base)
		}
		return ForwardInfo{}, false, nil
	}
	if err != nil {
		return ForwardInfo{}, false, err
	}
	if fi.ExpiresAt > 0 && time.Now().UTC().Unix() >= fi.ExpiresAt {
		return ForwardInfo{}, false, nil
	}
	return fi, true, nil
}

// SetForward sets a user's forward directive, keyed by canonical username, reporting
// whether the user existed. An empty destination clears the forward (the "none"
// choice). forwardType is ForwardCC or ForwardRedirect; any other value is rejected.
func (d *SQLDirectory) SetForward(username string, forwardType int, destination string) (bool, error) {
	return d.SetForwardWithOptions(username, forwardType, destination, ForwardOptions{})
}

// GetUserProperties returns a user's string-valued (PtUnicode) MAPI properties,
// keyed by full 32-bit proptag, for the admin contact/detail view. Binary
// properties and multi-valued rows (order_id > 1) are not returned.
func (d *SQLDirectory) GetUserProperties(username string) (out map[uint32]string, err error) {
	rows, err := d.db.Query(
		`SELECT p.proptag, p.propval_str
		   FROM user_properties p JOIN users u ON p.user_id = u.id
		  WHERE u.username = ? AND p.order_id = 1 AND p.propval_str IS NOT NULL`,
		strings.ToLower(strings.TrimSpace(username)))
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = map[uint32]string{}
	for rows.Next() {
		var tag uint32
		var val string
		if err := rows.Scan(&tag, &val); err != nil {
			return nil, err
		}
		out[tag] = val
	}
	return out, rows.Err()
}

// SetUserProperties writes the given string-valued MAPI properties for a user,
// reporting whether the user existed. It touches ONLY the proptags in the map:
// user_properties is a shared EAV table, so a non-empty value upserts that one
// proptag and an empty value deletes it, while every other property of the user
// (creationtime, address-book cloak bits, ...) is left intact. order_id is 1.
func (d *SQLDirectory) SetUserProperties(username string, props map[uint32]string) (existed bool, err error) {
	username = strings.ToLower(strings.TrimSpace(username))
	var id int64
	err = d.db.QueryRow(`SELECT id FROM users WHERE username = ?`, username).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer rollbackTx(tx, &err)
	hide := touchesHideMask(props)
	if hide {
		// Lock the user row before the property rows, the order syncHideMasks
		// takes too, so the two cannot deadlock or interleave.
		if _, err := tx.Exec(`SELECT id FROM users WHERE id = ? FOR UPDATE`, id); err != nil {
			return false, err
		}
	}
	if err := writeUserProperties(tx, id, props); err != nil {
		return false, err
	}
	// The hide mask's numeric copy changes in the same transaction as the
	// property, so a GAL query never sees one without the other.
	if hide {
		if err := syncHideMask(tx, id); err != nil {
			return false, err
		}
	}
	return true, tx.Commit()
}

// writeUserProperties upserts each non-empty property and deletes each empty one.
func writeUserProperties(tx *sql.Tx, id int64, props map[uint32]string) error {
	for tag, val := range props {
		val = strings.TrimSpace(val)
		if tag == prRoomCapacity {
			if err := validateRoomCapacity(val); err != nil {
				return fmt.Errorf("directory: %w", err)
			}
		}
		if val == "" {
			if _, err := tx.Exec(
				`DELETE FROM user_properties WHERE user_id = ? AND proptag = ? AND order_id = 1`,
				id, tag); err != nil {
				return err
			}
			continue
		}
		if _, err := tx.Exec(
			`INSERT INTO user_properties (user_id, proptag, order_id, propval_str, propval_bin) VALUES (?, ?, 1, ?, NULL)
			 ON DUPLICATE KEY UPDATE propval_str = VALUES(propval_str), propval_bin = NULL`,
			id, tag, val); err != nil {
			return err
		}
	}
	return nil
}

// CreateAlias maps an alternate address (aliasname) to a canonical user
// (mainname == users.username) in the aliases table. It refuses an alias that
// checkAlias rejects: the row is both an inbound route and a send-as identity, so
// an unusable one is never merely inert.
func (d *SQLDirectory) CreateAlias(aliasname, mainname string) error {
	return d.CreateAliasWithExpiry(aliasname, mainname, 0)
}

// DeleteAlias removes an alias mapping by its alias address.
func (d *SQLDirectory) DeleteAlias(aliasname string) (bool, error) {
	alias := strings.ToLower(strings.TrimSpace(aliasname))
	res, err := d.db.Exec(`DELETE FROM aliases WHERE aliasname = ?`, alias)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// AliasInfo is an alias address, the primary address it forwards to, and its optional Unix expiry.
type AliasInfo struct {
	ID        int64
	Alias     string
	Main      string
	ExpiresAt int64
}

// ListAliases returns every active alias, ordered by alias address, for the admin API.
func (d *SQLDirectory) ListAliases() (out []AliasInfo, err error) {
	out = []AliasInfo{}
	rows, err := d.db.Query(`SELECT id, aliasname, mainname, expires_at FROM aliases WHERE expires_at = 0 OR expires_at > ? ORDER BY aliasname`, time.Now().Unix())
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var ai AliasInfo
		if err := rows.Scan(&ai.ID, &ai.Alias, &ai.Main, &ai.ExpiresAt); err != nil {
			return nil, err
		}
		out = append(out, ai)
	}
	return out, rows.Err()
}

// cryptRounds is the work factor every password this directory hashes is stored
// with. sha512-crypt's own default is 5000, three orders of magnitude below what
// OWASP's 2025 guidance asks of a hash that has to survive a leaked database: a
// commodity GPU does hundreds of millions of SHA-512 per second, which recovers a
// 5000-round hash in minutes.
//
// The count is written into each hash, so raising it is backward compatible. An
// older hash keeps verifying at whatever factor it was made with, and is replaced
// at this one on its owner's next successful login.
const cryptRounds = 600000

// sqlCryptNewHash produces a sha512-crypt ($6$) hash with a random salt at
// activeCryptRounds, the active credential scheme work factor.
func sqlCryptNewHash(password string) (string, error) {
	return crypt.NewSHA512(password, activeCryptRounds)
}

// needsRehash reports whether a stored hash was made with less work than the
// active work factor requires.
func needsRehash(stored string) bool {
	return needsRehashAt(stored, activeCryptRounds)
}

func needsRehashAt(stored string, minRounds int) bool {
	rounds, ok := crypt.Rounds(stored)
	return !ok || rounds < minRounds
}

// sqlCryptVerify checks a password against a stored crypt(3) hash. Both schemes
// the directory accepts are handled there: $6$ (sha512-crypt, what it writes) and
// $1$ (md5-crypt), so a password set by an external crypt(3) tool interoperates.
func sqlCryptVerify(password, stored string) bool {
	return crypt.Verify(password, stored)
}
