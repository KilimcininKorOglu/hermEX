package directory

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"time"
)

const (
	// TransactionalKeyPrefix identifies scoped transactional mail API keys.
	TransactionalKeyPrefix = "hxtx_"
	// TransactionalSMTPUser is the fixed SMTP AUTH username used with scoped API keys.
	TransactionalSMTPUser = "apikey"
	// TransactionalScopeDomain scopes a key to one mail domain.
	TransactionalScopeDomain = "domain"
	// TransactionalScopeOrg scopes a key to every active domain attached to one org.
	TransactionalScopeOrg = "org"
	// MaxTransactionalKeys bounds the total number of transactional API keys.
	MaxTransactionalKeys = 500
	// MaxTransactionalAllowedSenders bounds the sender allowlist length per key.
	MaxTransactionalAllowedSenders = 100
	// MaxTransactionalHourlyQuota bounds the per-key hourly recipient quota.
	MaxTransactionalHourlyQuota = 1_000_000
	// DefaultTransactionalHourlyQuota is used when hourly_quota is omitted on create.
	DefaultTransactionalHourlyQuota = 100
	// TransactionalIdempotencyTTLSeconds defines how long idempotency keys remain valid (24h).
	TransactionalIdempotencyTTLSeconds = 86400
	// TransactionalUsageRetentionHours defines how long hourly usage buckets are kept (48h).
	TransactionalUsageRetentionHours = 48
	txKeySecretBytes                 = 32
)

var (
	// ErrInvalidTransactionalKey reports an invalid key configuration or sender allowlist entry.
	ErrInvalidTransactionalKey = errors.New("directory: invalid transactional key configuration")
	// ErrTooManyTransactionalKeys reports that MaxTransactionalKeys already exist.
	ErrTooManyTransactionalKeys = errors.New("directory: too many transactional keys")
)

// TransactionalKeyInfo describes a stored transactional API key without its raw secret.
type TransactionalKeyInfo struct {
	ID              int64    `json:"id"`
	Name            string   `json:"name"`
	Prefix          string   `json:"prefix"`
	ScopeType       string   `json:"scope_type"`
	ScopeID         int64    `json:"scope_id"`
	ScopeName       string   `json:"scope_name"`
	AllowedSenders  []string `json:"allowed_senders"`
	HourlyQuota     int      `json:"hourly_quota"`
	UsedThisHour    int      `json:"used_this_hour"`
	DefaultPriority int      `json:"default_priority"`
	Enabled         bool     `json:"enabled"`
	CreatedBy       string   `json:"created_by"`
	CreatedAt       int64    `json:"created_at"`
	UpdatedAt       int64    `json:"updated_at"`
	ExpiresAt       int64    `json:"expires_at"`
	LastUsedAt      int64    `json:"last_used_at"`
}

// TransactionalKeyCreateInput holds parameters for minting a scoped transactional key.
type TransactionalKeyCreateInput struct {
	Name            string
	ScopeType       string
	ScopeID         int64
	AllowedSenders  []string
	HourlyQuota     int
	DefaultPriority int
	CreatedBy       string
	ExpiresAt       int64
}

// TransactionalKeyUpdateInput holds mutable fields of an existing transactional key.
type TransactionalKeyUpdateInput struct {
	Name            *string
	AllowedSenders  *[]string
	HourlyQuota     *int
	DefaultPriority *int
	Enabled         *bool
	ExpiresAt       *int64
}

// TransactionalKeyAuth holds the dynamically resolved scope of an authenticated API key.
type TransactionalKeyAuth struct {
	ID              int64
	Name            string
	Prefix          string
	ScopeType       string
	ScopeID         int64
	AllowedDomains  map[string]bool
	AllowedSenders  []string
	HourlyQuota     int
	DefaultPriority int
}

// TransactionalKeyUsage reports the current and recent hourly usage of one key.
type TransactionalKeyUsage struct {
	KeyID       int64                     `json:"key_id"`
	HourlyQuota int                       `json:"hourly_quota"`
	CurrentHour int64                     `json:"current_hour"`
	Used        int                       `json:"used"`
	Remaining   int                       `json:"remaining"`
	Buckets     []TransactionalUsagePoint `json:"buckets"`
}

// TransactionalUsagePoint is one hourly recipient counter bucket.
type TransactionalUsagePoint struct {
	HourBucket int64 `json:"hour_bucket"`
	SentCount  int   `json:"sent_count"`
}

// TransactionalIdempotencyRecord stores the result of an earlier idempotent HTTP send.
type TransactionalIdempotencyRecord struct {
	KeyID          int64
	IdemKey        string
	MessageID      string
	RecipientCount int
	CreatedAt      int64
}

// ValidTransactionalScope reports whether scope is domain or org.
func ValidTransactionalScope(scope string) bool {
	return scope == TransactionalScopeDomain || scope == TransactionalScopeOrg
}

// AllowsDomain reports whether domain is active within this key's current scope.
func (a TransactionalKeyAuth) AllowsDomain(domain string) bool {
	d := strings.ToLower(strings.TrimSpace(domain))
	return d != "" && a.AllowedDomains[d]
}

// AllowsSender reports whether addr is permitted under both the key's active
// domain scope and its optional allowed_senders allowlist.
func (a TransactionalKeyAuth) AllowsSender(addr string) bool {
	email, dom, ok := parseNormalizedEmailAddr(addr)
	if !ok || !a.AllowsDomain(dom) {
		return false
	}
	if len(a.AllowedSenders) == 0 {
		return true
	}
	for _, pat := range a.AllowedSenders {
		if matchSenderPattern(pat, email, dom) {
			return true
		}
	}
	return false
}

func matchSenderPattern(pat, email, dom string) bool {
	if pdom, ok := strings.CutPrefix(pat, "*@"); ok {
		return pdom == dom
	}
	return pat == email
}

func parseNormalizedEmailAddr(raw string) (email, dom string, ok bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, "\r\n") {
		return "", "", false
	}
	parsed, err := mail.ParseAddress(trimmed)
	if err != nil {
		return "", "", false
	}
	email = strings.ToLower(strings.TrimSpace(parsed.Address))
	at := strings.LastIndex(email, "@")
	if at <= 0 || at == len(email)-1 || strings.Contains(email, " ") {
		return "", "", false
	}
	return email, email[at+1:], true
}

func hashTransactionalKey(raw string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(raw)))
	return hex.EncodeToString(sum[:])
}

func txHourBucket(now time.Time) int64 {
	return now.UTC().Unix() / 3600
}

// CreateTransactionalKey mints a new scoped API key and returns the raw secret once.
func (d *SQLDirectory) CreateTransactionalKey(in TransactionalKeyCreateInput) (string, TransactionalKeyInfo, error) {
	norm, err := d.normalizeTransactionalCreate(in)
	if err != nil {
		return "", TransactionalKeyInfo{}, err
	}
	rawBytes := make([]byte, txKeySecretBytes)
	if _, err := rand.Read(rawBytes); err != nil {
		return "", TransactionalKeyInfo{}, err
	}
	rawKey := TransactionalKeyPrefix + base64.RawURLEncoding.EncodeToString(rawBytes)
	prefix := capString(rawKey, 14)
	hash := hashTransactionalKey(rawKey)
	sendersJSON, err := json.Marshal(norm.AllowedSenders)
	if err != nil {
		return "", TransactionalKeyInfo{}, err
	}
	now := time.Now().Unix()
	id, err := d.insertTransactionalKey(norm, prefix, hash, string(sendersJSON), now)
	if err != nil {
		return "", TransactionalKeyInfo{}, err
	}
	info, _, err := d.GetTransactionalKey(id)
	return rawKey, info, err
}

func (d *SQLDirectory) normalizeTransactionalCreate(in TransactionalKeyCreateInput) (TransactionalKeyCreateInput, error) {
	in.Name = capString(strings.TrimSpace(in.Name), 128)
	if in.Name == "" {
		return in, fmt.Errorf("%w: name is required", ErrInvalidTransactionalKey)
	}
	in.ScopeType = strings.ToLower(strings.TrimSpace(in.ScopeType))
	if !ValidTransactionalScope(in.ScopeType) {
		return in, fmt.Errorf("%w: scope_type must be domain or org", ErrInvalidTransactionalKey)
	}
	if in.ScopeID <= 0 {
		return in, fmt.Errorf("%w: scope_id must be positive", ErrInvalidTransactionalKey)
	}
	if in.HourlyQuota == 0 {
		in.HourlyQuota = DefaultTransactionalHourlyQuota
	}
	if err := validateTxBounds(in.HourlyQuota, in.DefaultPriority, in.ExpiresAt); err != nil {
		return in, err
	}
	allowedDoms, err := d.resolveTransactionalScopeDomains(in.ScopeType, in.ScopeID, true)
	if err != nil {
		return in, err
	}
	senders, err := normalizeAllowedSenders(in.AllowedSenders, allowedDoms)
	if err != nil {
		return in, err
	}
	in.AllowedSenders = senders
	in.CreatedBy = capString(strings.ToLower(strings.TrimSpace(in.CreatedBy)), 320)
	return in, nil
}

func validateTxBounds(quota, prio int, expiresAt int64) error {
	if quota < 1 || quota > MaxTransactionalHourlyQuota {
		return fmt.Errorf("%w: hourly_quota must be 1..%d", ErrInvalidTransactionalKey, MaxTransactionalHourlyQuota)
	}
	if prio < -9 || prio > 9 {
		return fmt.Errorf("%w: default_priority must be -9..9", ErrInvalidTransactionalKey)
	}
	if expiresAt < 0 {
		return fmt.Errorf("%w: expires_at must be >= 0", ErrInvalidTransactionalKey)
	}
	return nil
}

func normalizeAllowedSenders(raw []string, scopeDomains map[string]bool) ([]string, error) {
	if len(raw) > MaxTransactionalAllowedSenders {
		return nil, fmt.Errorf("%w: too many allowed_senders (max %d)", ErrInvalidTransactionalKey, MaxTransactionalAllowedSenders)
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		norm, dom, err := parseAllowedSenderEntry(entry)
		if err != nil {
			return nil, err
		}
		if !scopeDomains[dom] {
			return nil, fmt.Errorf("%w: sender domain %q is outside key scope", ErrInvalidTransactionalKey, dom)
		}
		if !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	return out, nil
}

func parseAllowedSenderEntry(entry string) (norm, dom string, err error) {
	s := strings.ToLower(strings.TrimSpace(entry))
	if s == "" {
		return "", "", fmt.Errorf("%w: empty allowed_senders entry", ErrInvalidTransactionalKey)
	}
	if pdom, ok := strings.CutPrefix(s, "*@"); ok {
		if pdom == "" || strings.ContainsAny(pdom, " @*\r\n") || !strings.Contains(pdom, ".") {
			return "", "", fmt.Errorf("%w: invalid wildcard sender %q", ErrInvalidTransactionalKey, entry)
		}
		return "*@" + pdom, pdom, nil
	}
	email, d, ok := parseNormalizedEmailAddr(s)
	if !ok {
		return "", "", fmt.Errorf("%w: invalid sender address %q", ErrInvalidTransactionalKey, entry)
	}
	return email, d, nil
}

func (d *SQLDirectory) resolveTransactionalScopeDomains(scopeType string, scopeID int64, requireExist bool) (map[string]bool, error) {
	out := map[string]bool{}
	if scopeType == TransactionalScopeDomain {
		var name string
		err := d.db.QueryRow(`SELECT LOWER(domainname) FROM domains WHERE id = ? AND domain_status = 0`, scopeID).Scan(&name)
		if errors.Is(err, sql.ErrNoRows) {
			if requireExist {
				return nil, fmt.Errorf("%w: active domain %d not found", ErrInvalidTransactionalKey, scopeID)
			}
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		out[name] = true
		return out, nil
	}
	if requireExist {
		var one int
		if err := d.db.QueryRow(`SELECT 1 FROM orgs WHERE id = ?`, scopeID).Scan(&one); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, fmt.Errorf("%w: org %d not found", ErrInvalidTransactionalKey, scopeID)
			}
			return nil, err
		}
	}
	names, err := queryRows(d.db, `SELECT LOWER(domainname) FROM domains WHERE org_id = ? AND domain_status = 0`, []any{scopeID}, scanOne[string])
	if err != nil {
		return nil, err
	}
	for _, nm := range names {
		out[nm] = true
	}
	return out, nil
}

func (d *SQLDirectory) insertTransactionalKey(in TransactionalKeyCreateInput, prefix, hash, sendersJSON string, now int64) (id int64, err error) {
	tx, err := d.db.Begin()
	if err != nil {
		return 0, err
	}
	defer rollbackTx(tx, &err)

	var count int
	if err = tx.QueryRow(`SELECT COUNT(*) FROM transactional_api_keys`).Scan(&count); err != nil {
		return 0, err
	}
	if count >= MaxTransactionalKeys {
		return 0, ErrTooManyTransactionalKeys
	}
	res, err := tx.Exec(
		`INSERT INTO transactional_api_keys
		   (name, key_prefix, key_hash, scope_type, scope_id, allowed_senders_json, hourly_quota, default_priority, enabled, created_by, created_at, updated_at, expires_at, last_used_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, 0)`,
		in.Name, prefix, hash, in.ScopeType, in.ScopeID, sendersJSON, in.HourlyQuota, in.DefaultPriority, in.CreatedBy, now, now, in.ExpiresAt,
	)
	if err != nil {
		return 0, err
	}
	id, err = res.LastInsertId()
	if err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

const txKeySelectSQL = `
SELECT k.id, k.name, k.key_prefix, k.scope_type, k.scope_id,
       CASE WHEN k.scope_type = 'domain' THEN COALESCE(dm.domainname, '') ELSE COALESCE(og.name, '') END,
       k.allowed_senders_json, k.hourly_quota, COALESCE(u.sent_count, 0),
       k.default_priority, k.enabled, k.created_by, k.created_at, k.updated_at, k.expires_at, k.last_used_at
  FROM transactional_api_keys k
  LEFT JOIN domains dm ON k.scope_type = 'domain' AND dm.id = k.scope_id
  LEFT JOIN orgs og ON k.scope_type = 'org' AND og.id = k.scope_id
  LEFT JOIN transactional_key_usage u ON u.key_id = k.id AND u.hour_bucket = ?`

func scanTransactionalKeyInfo(scan func(dest ...any) error) (TransactionalKeyInfo, error) {
	var info TransactionalKeyInfo
	var sendersJSON string
	var enabled int
	err := scan(
		&info.ID, &info.Name, &info.Prefix, &info.ScopeType, &info.ScopeID, &info.ScopeName,
		&sendersJSON, &info.HourlyQuota, &info.UsedThisHour,
		&info.DefaultPriority, &enabled, &info.CreatedBy, &info.CreatedAt, &info.UpdatedAt, &info.ExpiresAt, &info.LastUsedAt,
	)
	if err != nil {
		return TransactionalKeyInfo{}, err
	}
	info.Enabled = enabled != 0
	info.AllowedSenders = decodeAllowedSenders(sendersJSON)
	return info, nil
}

func decodeAllowedSenders(raw string) []string {
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return []string{}
	}
	if out == nil {
		return []string{}
	}
	return out
}

// ListTransactionalKeys returns every transactional API key ordered newest first.
func (d *SQLDirectory) ListTransactionalKeys() (out []TransactionalKeyInfo, err error) {
	out = make([]TransactionalKeyInfo, 0)
	bucket := txHourBucket(time.Now())
	rows, err := d.db.Query(txKeySelectSQL+` ORDER BY k.id DESC`, bucket)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		info, scanErr := scanTransactionalKeyInfo(rows.Scan)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, info)
	}
	return out, rows.Err()
}

// GetTransactionalKey returns one transactional API key by ID.
func (d *SQLDirectory) GetTransactionalKey(id int64) (TransactionalKeyInfo, bool, error) {
	bucket := txHourBucket(time.Now())
	info, err := scanTransactionalKeyInfo(d.db.QueryRow(txKeySelectSQL+` WHERE k.id = ?`, bucket, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return TransactionalKeyInfo{}, false, nil
	}
	if err != nil {
		return TransactionalKeyInfo{}, false, err
	}
	return info, true, nil
}

// UpdateTransactionalKey updates mutable settings of an existing key.
func (d *SQLDirectory) UpdateTransactionalKey(id int64, in TransactionalKeyUpdateInput) (TransactionalKeyInfo, bool, error) {
	cur, found, err := d.GetTransactionalKey(id)
	if err != nil || !found {
		return TransactionalKeyInfo{}, found, err
	}
	next, err := d.mergeTransactionalUpdate(cur, in)
	if err != nil {
		return TransactionalKeyInfo{}, true, err
	}
	sendersJSON, err := json.Marshal(next.AllowedSenders)
	if err != nil {
		return TransactionalKeyInfo{}, true, err
	}
	enabled := 0
	if next.Enabled {
		enabled = 1
	}
	now := time.Now().Unix()
	if _, err := d.db.Exec(
		`UPDATE transactional_api_keys
		    SET name = ?, allowed_senders_json = ?, hourly_quota = ?, default_priority = ?, enabled = ?, expires_at = ?, updated_at = ?
		  WHERE id = ?`,
		next.Name, string(sendersJSON), next.HourlyQuota, next.DefaultPriority, enabled, next.ExpiresAt, now, id,
	); err != nil {
		return TransactionalKeyInfo{}, true, err
	}
	updated, ok, err := d.GetTransactionalKey(id)
	return updated, ok, err
}

func (d *SQLDirectory) mergeTransactionalUpdate(cur TransactionalKeyInfo, in TransactionalKeyUpdateInput) (TransactionalKeyInfo, error) {
	next, err := applyTxUpdateFields(cur, in)
	if err != nil {
		return next, err
	}
	if err := validateTxBounds(next.HourlyQuota, next.DefaultPriority, next.ExpiresAt); err != nil {
		return next, err
	}
	if in.AllowedSenders != nil {
		scopeDoms, err := d.resolveTransactionalScopeDomains(next.ScopeType, next.ScopeID, false)
		if err != nil {
			return next, err
		}
		senders, err := normalizeAllowedSenders(*in.AllowedSenders, scopeDoms)
		if err != nil {
			return next, err
		}
		next.AllowedSenders = senders
	}
	return next, nil
}

func applyTxUpdateFields(cur TransactionalKeyInfo, in TransactionalKeyUpdateInput) (TransactionalKeyInfo, error) {
	if in.Name != nil {
		cur.Name = capString(strings.TrimSpace(*in.Name), 128)
		if cur.Name == "" {
			return cur, fmt.Errorf("%w: name is required", ErrInvalidTransactionalKey)
		}
	}
	if in.HourlyQuota != nil {
		cur.HourlyQuota = *in.HourlyQuota
	}
	if in.DefaultPriority != nil {
		cur.DefaultPriority = *in.DefaultPriority
	}
	if in.Enabled != nil {
		cur.Enabled = *in.Enabled
	}
	if in.ExpiresAt != nil {
		cur.ExpiresAt = *in.ExpiresAt
	}
	return cur, nil
}

// SetTransactionalKeyEnabled toggles whether a key is active.
func (d *SQLDirectory) SetTransactionalKeyEnabled(id int64, enabled bool) (bool, error) {
	val := 0
	if enabled {
		val = 1
	}
	res, err := d.db.Exec(`UPDATE transactional_api_keys SET enabled = ?, updated_at = ? WHERE id = ?`, val, time.Now().Unix(), id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// DeleteTransactionalKey revokes and deletes a key (cascading usage and idempotency rows).
func (d *SQLDirectory) DeleteTransactionalKey(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM transactional_api_keys WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// AuthenticateTransactionalKey verifies a raw hxtx_ key, checks enabled/expiry,
// resolves its active domain scope dynamically, and updates last_used_at.
func (d *SQLDirectory) AuthenticateTransactionalKey(rawKey string) (TransactionalKeyAuth, bool, error) {
	trimmed := strings.TrimSpace(rawKey)
	if !strings.HasPrefix(trimmed, TransactionalKeyPrefix) {
		return TransactionalKeyAuth{}, false, nil
	}
	hash := hashTransactionalKey(trimmed)
	var auth TransactionalKeyAuth
	var sendersJSON string
	var enabled int
	var expiresAt int64
	err := d.db.QueryRow(
		`SELECT id, name, key_prefix, scope_type, scope_id, allowed_senders_json, hourly_quota, default_priority, enabled, expires_at
		   FROM transactional_api_keys
		  WHERE key_hash = ?`, hash,
	).Scan(&auth.ID, &auth.Name, &auth.Prefix, &auth.ScopeType, &auth.ScopeID, &sendersJSON, &auth.HourlyQuota, &auth.DefaultPriority, &enabled, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return TransactionalKeyAuth{}, false, nil
	}
	if err != nil {
		return TransactionalKeyAuth{}, false, err
	}
	now := time.Now().Unix()
	if enabled == 0 || (expiresAt > 0 && expiresAt <= now) {
		return TransactionalKeyAuth{}, false, nil
	}
	doms, err := d.resolveTransactionalScopeDomains(auth.ScopeType, auth.ScopeID, false)
	if err != nil {
		return TransactionalKeyAuth{}, false, err
	}
	if len(doms) == 0 {
		return TransactionalKeyAuth{}, false, nil
	}
	auth.AllowedDomains = doms
	auth.AllowedSenders = decodeAllowedSenders(sendersJSON)
	if _, uErr := d.db.Exec(`UPDATE transactional_api_keys SET last_used_at = ? WHERE id = ?`, now, auth.ID); uErr != nil {
		d.warn("transactional.last_used.fail", uErr, nil)
	}
	return auth, true, nil
}

// ConsumeTransactionalKeyQuota atomically reserves count recipients in the key's
// shared MariaDB hourly bucket. It also re-checks enabled, expiry, and hourly_quota
// inside the transaction so revocation or quota edits apply immediately across pods.
func (d *SQLDirectory) ConsumeTransactionalKeyQuota(keyID int64, count int, now time.Time) (remaining int, allowed bool, err error) {
	if keyID <= 0 || count < 1 {
		return 0, false, fmt.Errorf("%w: invalid quota reservation", ErrInvalidTransactionalKey)
	}
	tx, err := d.db.Begin()
	if err != nil {
		return 0, false, err
	}
	defer rollbackTx(tx, &err)

	remaining, allowed, err = reserveTxQuotaInTx(tx, keyID, count, now)
	if err != nil {
		return 0, false, err
	}
	if err = tx.Commit(); err != nil {
		return 0, false, err
	}
	return remaining, allowed, nil
}

func reserveTxQuotaInTx(tx *sql.Tx, keyID int64, count int, now time.Time) (int, bool, error) {
	quota, enabled, expiresAt, err := lockTxKeyForQuota(tx, keyID)
	if err != nil {
		return 0, false, err
	}
	if !enabled || (expiresAt > 0 && expiresAt <= now.Unix()) {
		return 0, false, nil
	}
	bucket := txHourBucket(now)
	used, err := lockTxUsageBucket(tx, keyID, bucket)
	if err != nil {
		return 0, false, err
	}
	if used+count > quota {
		return max(quota-used, 0), false, nil
	}
	if _, err = tx.Exec(`UPDATE transactional_key_usage SET sent_count = sent_count + ? WHERE key_id = ? AND hour_bucket = ?`, count, keyID, bucket); err != nil {
		return 0, false, err
	}
	return quota - (used + count), true, nil
}

func lockTxKeyForQuota(tx *sql.Tx, keyID int64) (quota int, enabled bool, expiresAt int64, err error) {
	var en int
	err = tx.QueryRow(`SELECT hourly_quota, enabled, expires_at FROM transactional_api_keys WHERE id = ? FOR UPDATE`, keyID).
		Scan(&quota, &en, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, 0, nil
	}
	return quota, en != 0, expiresAt, err
}

func lockTxUsageBucket(tx *sql.Tx, keyID, bucket int64) (int, error) {
	if _, err := tx.Exec(
		`INSERT INTO transactional_key_usage (key_id, hour_bucket, sent_count) VALUES (?, ?, 0)
		 ON DUPLICATE KEY UPDATE sent_count = sent_count`, keyID, bucket,
	); err != nil {
		return 0, err
	}
	var used int
	if err := tx.QueryRow(
		`SELECT sent_count FROM transactional_key_usage WHERE key_id = ? AND hour_bucket = ? FOR UPDATE`,
		keyID, bucket,
	).Scan(&used); err != nil {
		return 0, err
	}
	return used, nil
}

// RefundTransactionalKeyQuota returns count recipients to the key's hour bucket
// after a transient send failure.
func (d *SQLDirectory) RefundTransactionalKeyQuota(keyID int64, count int, now time.Time) error {
	if keyID <= 0 || count < 1 {
		return nil
	}
	bucket := txHourBucket(now)
	_, err := d.db.Exec(
		`UPDATE transactional_key_usage
		    SET sent_count = IF(sent_count > ?, sent_count - ?, 0)
		  WHERE key_id = ? AND hour_bucket = ?`,
		count, count, keyID, bucket,
	)
	return err
}

// GetTransactionalKeyUsage returns the current hour usage and up to hours recent buckets.
func (d *SQLDirectory) GetTransactionalKeyUsage(keyID int64, hours int) (TransactionalKeyUsage, bool, error) {
	info, found, err := d.GetTransactionalKey(keyID)
	if err != nil || !found {
		return TransactionalKeyUsage{}, found, err
	}
	if hours <= 0 || hours > 168 {
		hours = 24
	}
	curBucket := txHourBucket(time.Now())
	minBucket := curBucket - int64(hours) + 1
	rows, err := queryRows(d.db,
		`SELECT hour_bucket, sent_count FROM transactional_key_usage WHERE key_id = ? AND hour_bucket >= ? ORDER BY hour_bucket DESC`,
		[]any{keyID, minBucket},
		func(r *sql.Rows) (TransactionalUsagePoint, error) {
			var p TransactionalUsagePoint
			return p, r.Scan(&p.HourBucket, &p.SentCount)
		},
	)
	if err != nil {
		return TransactionalKeyUsage{}, true, err
	}
	rem := max(info.HourlyQuota-info.UsedThisHour, 0)
	return TransactionalKeyUsage{
		KeyID:       keyID,
		HourlyQuota: info.HourlyQuota,
		CurrentHour: curBucket,
		Used:        info.UsedThisHour,
		Remaining:   rem,
		Buckets:     rows,
	}, true, nil
}

// LookupTransactionalIdempotency returns a cached send record within the 24h window.
func (d *SQLDirectory) LookupTransactionalIdempotency(keyID int64, idemKey string, now time.Time) (TransactionalIdempotencyRecord, bool, error) {
	k := strings.TrimSpace(idemKey)
	if keyID <= 0 || k == "" {
		return TransactionalIdempotencyRecord{}, false, nil
	}
	cutoff := now.Unix() - TransactionalIdempotencyTTLSeconds
	var rec TransactionalIdempotencyRecord
	err := d.db.QueryRow(
		`SELECT key_id, idem_key, message_id, recipient_count, created_at
		   FROM transactional_idempotency
		  WHERE key_id = ? AND idem_key = ? AND created_at >= ?`,
		keyID, k, cutoff,
	).Scan(&rec.KeyID, &rec.IdemKey, &rec.MessageID, &rec.RecipientCount, &rec.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return TransactionalIdempotencyRecord{}, false, nil
	}
	if err != nil {
		return TransactionalIdempotencyRecord{}, false, err
	}
	return rec, true, nil
}

// SaveTransactionalIdempotency stores a completed send result for replay deduplication.
func (d *SQLDirectory) SaveTransactionalIdempotency(keyID int64, idemKey, messageID string, recipientCount int, now time.Time) error {
	k := capString(strings.TrimSpace(idemKey), 128)
	if keyID <= 0 || k == "" {
		return nil
	}
	_, err := d.db.Exec(
		`INSERT IGNORE INTO transactional_idempotency (key_id, idem_key, message_id, recipient_count, created_at)
		 VALUES (?, ?, ?, ?, ?)`,
		keyID, k, capString(messageID, 255), recipientCount, now.Unix(),
	)
	return err
}

// PruneTransactionalState deletes expired hourly usage buckets (>48h) and idempotency keys (>24h).
func (d *SQLDirectory) PruneTransactionalState(now time.Time) (usageDeleted, idemDeleted int64, err error) {
	minBucket := txHourBucket(now) - TransactionalUsageRetentionHours
	uRes, err := d.db.Exec(`DELETE FROM transactional_key_usage WHERE hour_bucket < ?`, minBucket)
	if err != nil {
		return 0, 0, err
	}
	usageDeleted, err = uRes.RowsAffected()
	if err != nil {
		return 0, 0, err
	}
	cutoff := now.Unix() - TransactionalIdempotencyTTLSeconds
	iRes, err := d.db.Exec(`DELETE FROM transactional_idempotency WHERE created_at < ?`, cutoff)
	if err != nil {
		return usageDeleted, 0, err
	}
	idemDeleted, err = iRes.RowsAffected()
	return usageDeleted, idemDeleted, err
}
