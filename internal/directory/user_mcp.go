package directory

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"time"
)

// Personal user MCP token prefix, limits, and settings bounds.
const (
	UserMCPTokenPrefix     = "hxumcp_"
	MaxUserMCPTokens       = 25
	userMCPSecretBytes     = 32
	userMCPTokenPrefixLen  = 14
	MinUserMCPRatePerMin   = 1
	MaxUserMCPRatePerMin   = 600
	DefUserMCPRatePerMin   = 60
	MinUserMCPMaxTTLDays   = 1
	MaxUserMCPMaxTTLDays   = 365
	DefUserMCPMaxTTLDays   = 90
	MinUserMCPMaxBodyBytes = 4096
	MaxUserMCPMaxBodyBytes = 524288
	DefUserMCPMaxBodyBytes = 65536
)

// Canonical fine-grained scopes for the personal user MCP endpoint (/mcp/user).
const (
	UserMCPScopeMailRead      = "mcp:mail.read"
	UserMCPScopeMailDraft     = "mcp:mail.draft"
	UserMCPScopeMailSend      = "mcp:mail.send"
	UserMCPScopeMailOrganize  = "mcp:mail.organize"
	UserMCPScopeCalendarRead  = "mcp:calendar.read"
	UserMCPScopeCalendarWrite = "mcp:calendar.write"
	UserMCPScopeContactsRead  = "mcp:contacts.read"
	UserMCPScopeContactsWrite = "mcp:contacts.write"
	UserMCPScopeTasksRead     = "mcp:tasks.read"
	UserMCPScopeTasksWrite    = "mcp:tasks.write"
	UserMCPScopeShared        = "mcp:shared"
	UserMCPScopePublicFolders = "mcp:public_folders"
)

// AllUserMCPScopes lists every valid personal MCP scope in canonical order.
var AllUserMCPScopes = []string{
	UserMCPScopeMailRead,
	UserMCPScopeMailDraft,
	UserMCPScopeMailSend,
	UserMCPScopeMailOrganize,
	UserMCPScopeCalendarRead,
	UserMCPScopeCalendarWrite,
	UserMCPScopeContactsRead,
	UserMCPScopeContactsWrite,
	UserMCPScopeTasksRead,
	UserMCPScopeTasksWrite,
	UserMCPScopeShared,
	UserMCPScopePublicFolders,
}

var (
	// ErrInvalidUserMCPScope reports an unsupported or empty personal MCP scope set.
	ErrInvalidUserMCPScope = errors.New("directory: invalid user mcp scope")
	// ErrTooManyUserMCPTokens reports that the account reached MaxUserMCPTokens.
	ErrTooManyUserMCPTokens = errors.New("directory: too many user mcp tokens")
	// ErrInvalidUserMCPSettings reports out-of-range user MCP settings.
	ErrInvalidUserMCPSettings = errors.New("directory: invalid user mcp settings")
)

// UserMCPSettings holds global operator governance for /mcp/user.
type UserMCPSettings struct {
	Enabled            bool  `json:"enabled"`
	AllowSend          bool  `json:"allow_send"`
	AllowShared        bool  `json:"allow_shared"`
	AllowPublicFolders bool  `json:"allow_public_folders"`
	RateLimitPerMin    int   `json:"rate_limit_per_min"`
	MaxTokenTTLDays    int   `json:"max_token_ttl_days"`
	MaxBodyBytes       int   `json:"max_body_bytes"`
	UpdatedAt          int64 `json:"updated_at"`
}

// UserMCPTokenInfo describes a stored personal MCP token without its secret.
type UserMCPTokenInfo struct {
	ID         int64    `json:"id"`
	UserID     int64    `json:"user_id"`
	Username   string   `json:"username"`
	Name       string   `json:"name"`
	Prefix     string   `json:"prefix"`
	Scopes     []string `json:"scopes"`
	CreatedAt  int64    `json:"created_at"`
	ExpiresAt  int64    `json:"expires_at"`
	LastUsedAt int64    `json:"last_used_at"`
}

// UserMCPTokenAuth holds the verified owner identity, mailbox path, and scopes.
type UserMCPTokenAuth struct {
	TokenID   int64
	TokenName string
	UserID    int64
	Username  string
	Mailbox   string
	Scopes    []string
}

// DefaultUserMCPSettings returns the fail-safe default policy (send disabled).
func DefaultUserMCPSettings() UserMCPSettings {
	return UserMCPSettings{
		Enabled:            true,
		AllowSend:          false,
		AllowShared:        true,
		AllowPublicFolders: true,
		RateLimitPerMin:    DefUserMCPRatePerMin,
		MaxTokenTTLDays:    DefUserMCPMaxTTLDays,
		MaxBodyBytes:       DefUserMCPMaxBodyBytes,
	}
}

// NormalizeAndValidateUserMCPSettings applies defaults for zero numeric fields
// and rejects values outside safe operating bounds.
func NormalizeAndValidateUserMCPSettings(s UserMCPSettings) (UserMCPSettings, error) {
	if s.RateLimitPerMin == 0 {
		s.RateLimitPerMin = DefUserMCPRatePerMin
	}
	if s.MaxTokenTTLDays == 0 {
		s.MaxTokenTTLDays = DefUserMCPMaxTTLDays
	}
	if s.MaxBodyBytes == 0 {
		s.MaxBodyBytes = DefUserMCPMaxBodyBytes
	}
	if s.RateLimitPerMin < MinUserMCPRatePerMin || s.RateLimitPerMin > MaxUserMCPRatePerMin {
		return UserMCPSettings{}, ErrInvalidUserMCPSettings
	}
	if s.MaxTokenTTLDays < MinUserMCPMaxTTLDays || s.MaxTokenTTLDays > MaxUserMCPMaxTTLDays {
		return UserMCPSettings{}, ErrInvalidUserMCPSettings
	}
	if s.MaxBodyBytes < MinUserMCPMaxBodyBytes || s.MaxBodyBytes > MaxUserMCPMaxBodyBytes {
		return UserMCPSettings{}, ErrInvalidUserMCPSettings
	}
	return s, nil
}

// ValidUserMCPScope reports whether scope is one of the canonical mcp:* scopes.
func ValidUserMCPScope(scope string) bool {
	return slices.Contains(AllUserMCPScopes, strings.ToLower(strings.TrimSpace(scope)))
}

// ParseUserMCPScopes validates, lowercases, deduplicates, and sorts a scope slice.
func ParseUserMCPScopes(scopes []string) ([]string, error) {
	seen := make(map[string]struct{}, len(scopes))
	out := make([]string, 0, len(scopes))
	for _, raw := range scopes {
		sc := strings.ToLower(strings.TrimSpace(raw))
		if sc == "" {
			continue
		}
		if !ValidUserMCPScope(sc) {
			return nil, ErrInvalidUserMCPScope
		}
		if _, dup := seen[sc]; dup {
			continue
		}
		seen[sc] = struct{}{}
		out = append(out, sc)
	}
	if len(out) == 0 {
		return nil, ErrInvalidUserMCPScope
	}
	slices.Sort(out)
	return out, nil
}

// GetUserMCPSettings returns the global /mcp/user governance row.
func (d *SQLDirectory) GetUserMCPSettings() (UserMCPSettings, bool, error) {
	var s UserMCPSettings
	var enabled, allowSend, allowShared, allowPublic int
	err := d.db.QueryRow(
		`SELECT enabled, allow_send, allow_shared, allow_public_folders,
		        rate_limit_per_min, max_token_ttl_days, max_body_bytes, updated_at
		   FROM user_mcp_settings WHERE id = 1`,
	).Scan(&enabled, &allowSend, &allowShared, &allowPublic,
		&s.RateLimitPerMin, &s.MaxTokenTTLDays, &s.MaxBodyBytes, &s.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultUserMCPSettings(), false, nil
	}
	if err != nil {
		return UserMCPSettings{}, false, err
	}
	s.Enabled = enabled != 0
	s.AllowSend = allowSend != 0
	s.AllowShared = allowShared != 0
	s.AllowPublicFolders = allowPublic != 0
	return s, true, nil
}

// SetUserMCPSettings validates and persists the global /mcp/user governance row.
func (d *SQLDirectory) SetUserMCPSettings(s UserMCPSettings) error {
	norm, err := NormalizeAndValidateUserMCPSettings(s)
	if err != nil {
		return err
	}
	now := time.Now().Unix()
	_, err = d.db.Exec(
		`INSERT INTO user_mcp_settings (
			id, enabled, allow_send, allow_shared, allow_public_folders,
			rate_limit_per_min, max_token_ttl_days, max_body_bytes, updated_at
		) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			enabled = VALUES(enabled),
			allow_send = VALUES(allow_send),
			allow_shared = VALUES(allow_shared),
			allow_public_folders = VALUES(allow_public_folders),
			rate_limit_per_min = VALUES(rate_limit_per_min),
			max_token_ttl_days = VALUES(max_token_ttl_days),
			max_body_bytes = VALUES(max_body_bytes),
			updated_at = VALUES(updated_at)`,
		boolToInt(norm.Enabled),
		boolToInt(norm.AllowSend),
		boolToInt(norm.AllowShared),
		boolToInt(norm.AllowPublicFolders),
		norm.RateLimitPerMin,
		norm.MaxTokenTTLDays,
		norm.MaxBodyBytes,
		now,
	)
	return err
}

// CreateUserMCPToken mints a scoped personal MCP Bearer token (hxumcp_) and returns the secret once.
func (d *SQLDirectory) CreateUserMCPToken(userID int64, name string, scopes []string, expiresAt int64) (string, UserMCPTokenInfo, error) {
	normScopes, err := ParseUserMCPScopes(scopes)
	if err != nil {
		return "", UserMCPTokenInfo{}, err
	}
	name = capString(strings.TrimSpace(name), 128)
	if name == "" {
		name = "Personal MCP Client"
	}
	rawBytes := make([]byte, userMCPSecretBytes)
	if _, err = rand.Read(rawBytes); err != nil {
		return "", UserMCPTokenInfo{}, err
	}
	rawToken := UserMCPTokenPrefix + base64.RawURLEncoding.EncodeToString(rawBytes)
	prefix := capString(rawToken, userMCPTokenPrefixLen)
	hash := hashMCPToken(rawToken)
	now := time.Now().Unix()

	cfg, _, err := d.GetUserMCPSettings()
	if err != nil {
		return "", UserMCPTokenInfo{}, err
	}
	maxExp := now + int64(cfg.MaxTokenTTLDays)*86400
	if expiresAt <= now || expiresAt > maxExp {
		expiresAt = maxExp
	}
	info, err := d.insertUserMCPToken(userID, name, prefix, hash, normScopes, now, expiresAt)
	if err != nil {
		return "", UserMCPTokenInfo{}, err
	}
	return rawToken, info, nil
}

func (d *SQLDirectory) insertUserMCPToken(userID int64, name, prefix, hash string, scopes []string, now, expiresAt int64) (UserMCPTokenInfo, error) {
	var err error
	tx, err := d.db.Begin()
	if err != nil {
		return UserMCPTokenInfo{}, err
	}
	defer rollbackTx(tx, &err)

	var username string
	if err = tx.QueryRow(`SELECT username FROM users WHERE id = ? AND address_status = 0 AND must_change_password = 0 FOR UPDATE`, userID).Scan(&username); err != nil {
		return UserMCPTokenInfo{}, err
	}
	var count int
	if err = tx.QueryRow(`SELECT COUNT(*) FROM user_mcp_tokens WHERE user_id = ?`, userID).Scan(&count); err != nil {
		return UserMCPTokenInfo{}, err
	}
	if count >= MaxUserMCPTokens {
		return UserMCPTokenInfo{}, ErrTooManyUserMCPTokens
	}
	res, err := tx.Exec(
		`INSERT INTO user_mcp_tokens (user_id, name, token_prefix, token_hash, scopes, created_at, expires_at, last_used_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, 0)`,
		userID, name, prefix, hash, strings.Join(scopes, " "), now, expiresAt,
	)
	if err != nil {
		return UserMCPTokenInfo{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return UserMCPTokenInfo{}, err
	}
	if err = tx.Commit(); err != nil {
		return UserMCPTokenInfo{}, err
	}
	return UserMCPTokenInfo{
		ID:        id,
		UserID:    userID,
		Username:  username,
		Name:      name,
		Prefix:    prefix,
		Scopes:    scopes,
		CreatedAt: now,
		ExpiresAt: expiresAt,
	}, nil
}

// ListUserMCPTokens lists tokens owned by userID, or all tokens when all is true.
func (d *SQLDirectory) ListUserMCPTokens(userID int64, all bool) (out []UserMCPTokenInfo, err error) {
	query := `SELECT t.id, t.user_id, u.username, t.name, t.token_prefix, t.scopes, t.created_at, t.expires_at, t.last_used_at
		FROM user_mcp_tokens t JOIN users u ON u.id = t.user_id`
	var args []any
	if !all {
		query += ` WHERE t.user_id = ?`
		args = append(args, userID)
	}
	query += ` ORDER BY t.id DESC`

	rows, err := d.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)

	out = []UserMCPTokenInfo{}
	for rows.Next() {
		var item UserMCPTokenInfo
		var rawScopes string
		if sErr := rows.Scan(
			&item.ID, &item.UserID, &item.Username, &item.Name,
			&item.Prefix, &rawScopes, &item.CreatedAt, &item.ExpiresAt, &item.LastUsedAt,
		); sErr != nil {
			return nil, sErr
		}
		item.Scopes = strings.Fields(rawScopes)
		out = append(out, item)
	}
	return out, rows.Err()
}

// DeleteUserMCPToken revokes a personal MCP token by ID; when allowAny is false, ownerUserID must match.
func (d *SQLDirectory) DeleteUserMCPToken(id, ownerUserID int64, allowAny bool) (bool, error) {
	var res sql.Result
	var err error
	if allowAny {
		res, err = d.db.Exec(`DELETE FROM user_mcp_tokens WHERE id = ?`, id)
	} else {
		res, err = d.db.Exec(`DELETE FROM user_mcp_tokens WHERE id = ? AND user_id = ?`, id, ownerUserID)
	}
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// AuthenticateUserMCPToken validates a raw hxumcp_ Bearer token for an active user
// without a forced password change, rejecting expired tokens and recording last_used_at.
func (d *SQLDirectory) AuthenticateUserMCPToken(rawToken string) (UserMCPTokenAuth, bool, error) {
	rawToken = strings.TrimSpace(rawToken)
	if !strings.HasPrefix(rawToken, UserMCPTokenPrefix) {
		return UserMCPTokenAuth{}, false, nil
	}
	hash := hashMCPToken(rawToken)
	var auth UserMCPTokenAuth
	var rawScopes string
	var expiresAt int64
	err := d.db.QueryRow(
		`SELECT t.id, t.name, t.user_id, u.username, u.maildir, t.scopes, t.expires_at
		   FROM user_mcp_tokens t
		   JOIN users u ON u.id = t.user_id
		  WHERE t.token_hash = ? AND u.address_status = 0 AND u.must_change_password = 0`,
		hash,
	).Scan(&auth.TokenID, &auth.TokenName, &auth.UserID, &auth.Username, &auth.Mailbox, &rawScopes, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return UserMCPTokenAuth{}, false, nil
	}
	if err != nil {
		return UserMCPTokenAuth{}, false, err
	}
	now := time.Now().Unix()
	if expiresAt > 0 && now >= expiresAt {
		return UserMCPTokenAuth{}, false, nil
	}
	if auth.Mailbox == "" {
		return UserMCPTokenAuth{}, false, nil
	}
	if _, uErr := d.db.Exec(`UPDATE user_mcp_tokens SET last_used_at = ? WHERE id = ?`, now, auth.TokenID); uErr != nil {
		return UserMCPTokenAuth{}, false, uErr
	}
	auth.Scopes = strings.Fields(rawScopes)
	return auth, true, nil
}

// LookupActiveUserMailboxForMCP resolves an active user's mailbox path for OAuth2
// Bearer calls to /mcp/user, denying suspended accounts, inactive domains, and
// accounts with must_change_password set.
func (d *SQLDirectory) LookupActiveUserMailboxForMCP(email string) (userID int64, mailbox string, ok bool, err error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		return 0, "", false, nil
	}
	err = d.db.QueryRow(
		`SELECT id, maildir FROM users WHERE username = ? AND address_status = 0 AND must_change_password = 0`,
		email,
	).Scan(&userID, &mailbox)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", false, nil
	}
	if err != nil {
		return 0, "", false, err
	}
	if mailbox == "" {
		return 0, "", false, nil
	}
	return userID, mailbox, true, nil
}

// ListUserMCPAuditEvents returns recent /mcp/user audit records belonging to email.
func (d *SQLDirectory) ListUserMCPAuditEvents(email string, limit int) ([]AuditEvent, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		return []AuditEvent{}, nil
	}
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	items, _, err := d.ListAuditEvents(AuditFilter{
		Source:    AuditSourceUserMCP,
		Category:  "user_mcp",
		Actor:     email,
		AllScopes: true,
		Limit:     limit,
	})
	return items, err
}
