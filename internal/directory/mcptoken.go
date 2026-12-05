package directory

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

const (
	// MCPScopeRead grants read-only access within the owner's RBAC permissions.
	MCPScopeRead = "read"
	// MCPScopeReadWrite grants read and write access within the owner's RBAC permissions.
	MCPScopeReadWrite = "read_write"
	// MCPTokenPrefix identifies hermEX MCP Bearer tokens.
	MCPTokenPrefix = "hxmcp_"
	// MaxMCPTokensPerUser bounds how many MCP tokens one admin account may hold.
	MaxMCPTokensPerUser = 50
	mcpSecretBytes      = 32
)

var (
	// ErrInvalidMCPScope reports an unsupported MCP token scope.
	ErrInvalidMCPScope = errors.New("directory: invalid mcp token scope")
	// ErrTooManyMCPTokens reports that the account already holds MaxMCPTokensPerUser tokens.
	ErrTooManyMCPTokens = errors.New("directory: too many mcp tokens")
)

// MCPTokenInfo describes a stored MCP token without its secret.
type MCPTokenInfo struct {
	ID         int64  `json:"id"`
	UserID     int64  `json:"user_id"`
	Username   string `json:"username"`
	Name       string `json:"name"`
	Prefix     string `json:"prefix"`
	Scope      string `json:"scope"`
	CreatedAt  int64  `json:"created_at"`
	ExpiresAt  int64  `json:"expires_at"`
	LastUsedAt int64  `json:"last_used_at"`
}

// MCPTokenAuth holds the authenticated owner identity, token metadata, and scope.
type MCPTokenAuth struct {
	TokenID   int64
	TokenName string
	UserID    int64
	Username  string
	Scope     string
}

// ValidMCPScope reports whether scope is MCPScopeRead or MCPScopeReadWrite.
func ValidMCPScope(scope string) bool {
	return scope == MCPScopeRead || scope == MCPScopeReadWrite
}

func hashMCPToken(raw string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(raw)))
	return hex.EncodeToString(sum[:])
}

// CreateMCPToken mints a new MCP Bearer token for userID and returns the secret once.
func (d *SQLDirectory) CreateMCPToken(userID int64, name, scope string, expiresAt int64) (string, MCPTokenInfo, error) {
	if !ValidMCPScope(scope) {
		return "", MCPTokenInfo{}, ErrInvalidMCPScope
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = "MCP Client"
	}
	name = capString(name, 128)

	rawBytes := make([]byte, mcpSecretBytes)
	if _, err := rand.Read(rawBytes); err != nil {
		return "", MCPTokenInfo{}, err
	}
	rawToken := MCPTokenPrefix + base64.RawURLEncoding.EncodeToString(rawBytes)
	prefix := capString(rawToken, 14)
	hash := hashMCPToken(rawToken)
	now := time.Now().Unix()

	info, err := d.insertMCPToken(userID, name, prefix, hash, scope, now, expiresAt)
	if err != nil {
		return "", MCPTokenInfo{}, err
	}
	return rawToken, info, nil
}

func (d *SQLDirectory) insertMCPToken(userID int64, name, prefix, hash, scope string, now, expiresAt int64) (MCPTokenInfo, error) {
	var err error
	tx, err := d.db.Begin()
	if err != nil {
		return MCPTokenInfo{}, err
	}
	defer rollbackTx(tx, &err)

	var username string
	if err = tx.QueryRow(`SELECT username FROM users WHERE id = ? FOR UPDATE`, userID).Scan(&username); err != nil {
		return MCPTokenInfo{}, err
	}
	var count int
	if err = tx.QueryRow(`SELECT COUNT(*) FROM mcp_tokens WHERE user_id = ?`, userID).Scan(&count); err != nil {
		return MCPTokenInfo{}, err
	}
	if count >= MaxMCPTokensPerUser {
		return MCPTokenInfo{}, ErrTooManyMCPTokens
	}
	res, err := tx.Exec(
		`INSERT INTO mcp_tokens (user_id, name, token_prefix, token_hash, scope, created_at, expires_at, last_used_at) VALUES (?, ?, ?, ?, ?, ?, ?, 0)`,
		userID, name, prefix, hash, scope, now, expiresAt,
	)
	if err != nil {
		return MCPTokenInfo{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return MCPTokenInfo{}, err
	}
	if err = tx.Commit(); err != nil {
		return MCPTokenInfo{}, err
	}
	return MCPTokenInfo{
		ID:        id,
		UserID:    userID,
		Username:  username,
		Name:      name,
		Prefix:    prefix,
		Scope:     scope,
		CreatedAt: now,
		ExpiresAt: expiresAt,
	}, nil
}

// ListMCPTokens returns MCP tokens owned by userID, or all tokens when all is true.
func (d *SQLDirectory) ListMCPTokens(userID int64, all bool) (out []MCPTokenInfo, err error) {
	query := `SELECT t.id, t.user_id, u.username, t.name, t.token_prefix, t.scope, t.created_at, t.expires_at, t.last_used_at
		FROM mcp_tokens t JOIN users u ON u.id = t.user_id`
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

	for rows.Next() {
		var item MCPTokenInfo
		if err := rows.Scan(
			&item.ID, &item.UserID, &item.Username, &item.Name,
			&item.Prefix, &item.Scope, &item.CreatedAt, &item.ExpiresAt, &item.LastUsedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// DeleteMCPToken revokes a token by ID. When allowAny is false, ownerUserID must match.
func (d *SQLDirectory) DeleteMCPToken(id, ownerUserID int64, allowAny bool) (bool, error) {
	var res sql.Result
	var err error
	if allowAny {
		res, err = d.db.Exec(`DELETE FROM mcp_tokens WHERE id = ?`, id)
	} else {
		res, err = d.db.Exec(`DELETE FROM mcp_tokens WHERE id = ? AND user_id = ?`, id, ownerUserID)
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

// AuthenticateMCPToken validates a raw Bearer token, ensuring the owning user is
// active (address_status = 0) and the token has not expired, then updates last_used_at.
func (d *SQLDirectory) AuthenticateMCPToken(rawToken string) (MCPTokenAuth, bool, error) {
	rawToken = strings.TrimSpace(rawToken)
	if !strings.HasPrefix(rawToken, MCPTokenPrefix) {
		return MCPTokenAuth{}, false, nil
	}
	hash := hashMCPToken(rawToken)
	var auth MCPTokenAuth
	var expiresAt int64
	err := d.db.QueryRow(
		`SELECT t.id, t.name, t.user_id, u.username, t.scope, t.expires_at
		 FROM mcp_tokens t
		 JOIN users u ON u.id = t.user_id
		 WHERE t.token_hash = ? AND u.address_status = 0`,
		hash,
	).Scan(&auth.TokenID, &auth.TokenName, &auth.UserID, &auth.Username, &auth.Scope, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return MCPTokenAuth{}, false, nil
	}
	if err != nil {
		return MCPTokenAuth{}, false, err
	}
	now := time.Now().Unix()
	if expiresAt > 0 && now >= expiresAt {
		return MCPTokenAuth{}, false, nil
	}
	if _, uErr := d.db.Exec(`UPDATE mcp_tokens SET last_used_at = ? WHERE id = ?`, now, auth.TokenID); uErr != nil {
		return MCPTokenAuth{}, false, uErr
	}
	return auth, true, nil
}
