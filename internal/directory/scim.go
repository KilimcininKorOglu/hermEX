package directory

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// SCIMTokenPrefix identifies hermEX SCIM 2.0 Bearer tokens.
	SCIMTokenPrefix = "hxscim_"
	// SCIMScopeSystem grants provisioning access across every domain.
	SCIMScopeSystem = "system"
	// SCIMScopeOrg grants provisioning access to domains attached to one organization.
	SCIMScopeOrg = "org"
	// SCIMScopeDomain grants provisioning access to one mail domain.
	SCIMScopeDomain = "domain"
	// SCIMDeleteModeSuspend suspends the user and preserves the mailbox on SCIM DELETE.
	SCIMDeleteModeSuspend = "suspend"
	// SCIMDeleteModeHardDelete deletes the user record (preserving maildir) on SCIM DELETE.
	SCIMDeleteModeHardDelete = "hard_delete"
	// MaxSCIMTokens bounds the total number of SCIM provisioning tokens.
	MaxSCIMTokens   = 200
	scimSecretBytes = 32
)

var (
	// ErrInvalidSCIMToken reports an invalid SCIM token scope, domain, or delete mode.
	ErrInvalidSCIMToken = errors.New("directory: invalid scim token configuration")
	// ErrTooManySCIMTokens reports that MaxSCIMTokens tokens already exist.
	ErrTooManySCIMTokens = errors.New("directory: too many scim tokens")
)

// SCIMTokenInfo describes a stored SCIM token without its raw secret.
type SCIMTokenInfo struct {
	ID                int64  `json:"id"`
	Name              string `json:"name"`
	Prefix            string `json:"prefix"`
	ScopeType         string `json:"scope_type"`
	ScopeID           int64  `json:"scope_id"`
	DefaultDomainID   int64  `json:"default_domain_id"`
	DefaultDomainName string `json:"default_domain_name"`
	DeleteMode        string `json:"delete_mode"`
	Enabled           bool   `json:"enabled"`
	CreatedBy         string `json:"created_by"`
	CreatedAt         int64  `json:"created_at"`
	ExpiresAt         int64  `json:"expires_at"`
	LastUsedAt        int64  `json:"last_used_at"`
}

// SCIMTokenCreateInput holds the parameters for minting a SCIM Bearer token.
type SCIMTokenCreateInput struct {
	Name            string
	ScopeType       string
	ScopeID         int64
	DefaultDomainID int64
	DeleteMode      string
	CreatedBy       string
	ExpiresAt       int64
}

// SCIMTokenAuth carries the resolved tenant scope of an authenticated SCIM token.
type SCIMTokenAuth struct {
	TokenID           int64
	TokenName         string
	ScopeType         string
	ScopeID           int64
	AllDomains        bool
	AllowedDomainIDs  map[int64]bool
	DefaultDomainID   int64
	DefaultDomainName string
	DeleteMode        string
}

// AllowsDomain reports whether this token authorizes operations on domainID.
func (a SCIMTokenAuth) AllowsDomain(domainID int64) bool {
	if a.AllDomains {
		return true
	}
	return a.AllowedDomainIDs[domainID]
}

// SCIMUserLink maps a local user ID to a stable SCIM UUID and metadata.
type SCIMUserLink struct {
	UserID     int64
	SCIMID     string
	ExternalID string
	CreatedAt  int64
	UpdatedAt  int64
	Version    uint64
}

// SCIMGroupLink maps a local mlists ID to a stable SCIM UUID and display name.
type SCIMGroupLink struct {
	MListID     int64
	SCIMID      string
	ExternalID  string
	DisplayName string
	CreatedAt   int64
	UpdatedAt   int64
	Version     uint64
}

// ValidSCIMScope reports whether scope is system, org, or domain.
func ValidSCIMScope(scope string) bool {
	switch scope {
	case SCIMScopeSystem, SCIMScopeOrg, SCIMScopeDomain:
		return true
	default:
		return false
	}
}

// ValidSCIMDeleteMode reports whether mode is suspend or hard_delete.
func ValidSCIMDeleteMode(mode string) bool {
	return mode == SCIMDeleteModeSuspend || mode == SCIMDeleteModeHardDelete
}

func hashSCIMToken(raw string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(raw)))
	return hex.EncodeToString(sum[:])
}

func newSCIMID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	// RFC 4122 version 4 and variant bits.
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// CreateSCIMToken mints a new SCIM Bearer token and returns the raw secret once.
func (d *SQLDirectory) CreateSCIMToken(in SCIMTokenCreateInput) (string, SCIMTokenInfo, error) {
	norm, err := d.normalizeSCIMTokenInput(in)
	if err != nil {
		return "", SCIMTokenInfo{}, err
	}
	rawBytes := make([]byte, scimSecretBytes)
	if _, err := rand.Read(rawBytes); err != nil {
		return "", SCIMTokenInfo{}, err
	}
	rawToken := SCIMTokenPrefix + base64.RawURLEncoding.EncodeToString(rawBytes)
	prefix := capString(rawToken, 14)
	hash := hashSCIMToken(rawToken)
	now := time.Now().Unix()

	info, err := d.insertSCIMToken(norm, prefix, hash, now)
	if err != nil {
		return "", SCIMTokenInfo{}, err
	}
	return rawToken, info, nil
}

func (d *SQLDirectory) normalizeSCIMTokenInput(in SCIMTokenCreateInput) (SCIMTokenCreateInput, error) {
	in.Name = capString(strings.TrimSpace(in.Name), 128)
	if in.Name == "" {
		return in, fmt.Errorf("%w: name is required", ErrInvalidSCIMToken)
	}
	in.ScopeType = strings.ToLower(strings.TrimSpace(in.ScopeType))
	if !ValidSCIMScope(in.ScopeType) {
		return in, fmt.Errorf("%w: scope_type must be system, org, or domain", ErrInvalidSCIMToken)
	}
	in.DeleteMode = strings.ToLower(strings.TrimSpace(in.DeleteMode))
	if in.DeleteMode == "" {
		in.DeleteMode = SCIMDeleteModeSuspend
	}
	if !ValidSCIMDeleteMode(in.DeleteMode) {
		return in, fmt.Errorf("%w: delete_mode must be suspend or hard_delete", ErrInvalidSCIMToken)
	}
	in.CreatedBy = capString(strings.ToLower(strings.TrimSpace(in.CreatedBy)), 320)
	if in.ExpiresAt < 0 {
		return in, fmt.Errorf("%w: invalid expires_at", ErrInvalidSCIMToken)
	}
	return d.validateSCIMTokenScope(in)
}

func (d *SQLDirectory) validateSCIMTokenScope(in SCIMTokenCreateInput) (SCIMTokenCreateInput, error) {
	switch in.ScopeType {
	case SCIMScopeSystem:
		if in.ScopeID != 0 {
			return in, fmt.Errorf("%w: system scope requires scope_id 0", ErrInvalidSCIMToken)
		}
		return in, d.checkSCIMDefaultDomain(in.DefaultDomainID, 0)
	case SCIMScopeOrg:
		if in.ScopeID <= 0 {
			return in, fmt.Errorf("%w: org scope requires a positive scope_id", ErrInvalidSCIMToken)
		}
		if err := d.requireOrgExists(in.ScopeID); err != nil {
			return in, err
		}
		return in, d.checkSCIMDefaultDomain(in.DefaultDomainID, in.ScopeID)
	case SCIMScopeDomain:
		return d.validateSCIMDomainScope(in)
	default:
		return in, ErrInvalidSCIMToken
	}
}

func (d *SQLDirectory) validateSCIMDomainScope(in SCIMTokenCreateInput) (SCIMTokenCreateInput, error) {
	if in.ScopeID <= 0 {
		return in, fmt.Errorf("%w: domain scope requires a positive scope_id", ErrInvalidSCIMToken)
	}
	if in.DefaultDomainID == 0 {
		in.DefaultDomainID = in.ScopeID
	}
	if in.DefaultDomainID != in.ScopeID {
		return in, fmt.Errorf("%w: domain scope default_domain_id must match scope_id", ErrInvalidSCIMToken)
	}
	var exists int
	err := d.db.QueryRow(`SELECT COUNT(*) FROM domains WHERE id = ?`, in.ScopeID).Scan(&exists)
	if err != nil {
		return in, err
	}
	if exists == 0 {
		return in, fmt.Errorf("%w: domain %d not found", ErrInvalidSCIMToken, in.ScopeID)
	}
	return in, nil
}

func (d *SQLDirectory) requireOrgExists(orgID int64) error {
	var exists int
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM orgs WHERE id = ?`, orgID).Scan(&exists); err != nil {
		return err
	}
	if exists == 0 {
		return fmt.Errorf("%w: organization %d not found", ErrInvalidSCIMToken, orgID)
	}
	return nil
}

func (d *SQLDirectory) checkSCIMDefaultDomain(domainID, requiredOrgID int64) error {
	if domainID == 0 {
		return nil
	}
	if domainID < 0 {
		return fmt.Errorf("%w: invalid default_domain_id", ErrInvalidSCIMToken)
	}
	var orgID int64
	err := d.db.QueryRow(`SELECT org_id FROM domains WHERE id = ?`, domainID).Scan(&orgID)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: default domain %d not found", ErrInvalidSCIMToken, domainID)
	}
	if err != nil {
		return err
	}
	if requiredOrgID > 0 && orgID != requiredOrgID {
		return fmt.Errorf("%w: default domain %d does not belong to org %d", ErrInvalidSCIMToken, domainID, requiredOrgID)
	}
	return nil
}

func (d *SQLDirectory) insertSCIMToken(in SCIMTokenCreateInput, prefix, hash string, now int64) (SCIMTokenInfo, error) {
	var err error
	tx, err := d.db.Begin()
	if err != nil {
		return SCIMTokenInfo{}, err
	}
	defer rollbackTx(tx, &err)

	var count int
	if err = tx.QueryRow(`SELECT COUNT(*) FROM scim_tokens`).Scan(&count); err != nil {
		return SCIMTokenInfo{}, err
	}
	if count >= MaxSCIMTokens {
		return SCIMTokenInfo{}, ErrTooManySCIMTokens
	}
	res, err := tx.Exec(
		`INSERT INTO scim_tokens
		   (name, token_prefix, token_hash, scope_type, scope_id, default_domain_id, delete_mode, enabled, created_by, created_at, expires_at, last_used_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, 0)`,
		in.Name, prefix, hash, in.ScopeType, in.ScopeID, in.DefaultDomainID, in.DeleteMode, in.CreatedBy, now, in.ExpiresAt,
	)
	if err != nil {
		return SCIMTokenInfo{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return SCIMTokenInfo{}, err
	}
	if err = tx.Commit(); err != nil {
		return SCIMTokenInfo{}, err
	}
	info, _, err := d.GetSCIMToken(id)
	return info, err
}

// #nosec G101 -- SQL column list constant, not a secret
const scimTokenSelectSQL = `
SELECT t.id, t.name, t.token_prefix, t.scope_type, t.scope_id, t.default_domain_id,
       COALESCE(dm.domainname, ''), t.delete_mode, t.enabled, t.created_by,
       t.created_at, t.expires_at, t.last_used_at
  FROM scim_tokens t
  LEFT JOIN domains dm ON dm.id = t.default_domain_id`

func scanSCIMToken(scan func(dest ...any) error) (SCIMTokenInfo, error) {
	var info SCIMTokenInfo
	var enabled int
	err := scan(
		&info.ID, &info.Name, &info.Prefix, &info.ScopeType, &info.ScopeID, &info.DefaultDomainID,
		&info.DefaultDomainName, &info.DeleteMode, &enabled, &info.CreatedBy,
		&info.CreatedAt, &info.ExpiresAt, &info.LastUsedAt,
	)
	info.Enabled = enabled != 0
	return info, err
}

// ListSCIMTokens returns every SCIM token ordered newest first.
func (d *SQLDirectory) ListSCIMTokens() (out []SCIMTokenInfo, err error) {
	rows, err := d.db.Query(scimTokenSelectSQL + ` ORDER BY t.id DESC`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		info, scanErr := scanSCIMToken(rows.Scan)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, info)
	}
	return out, rows.Err()
}

// GetSCIMToken returns one SCIM token by ID.
func (d *SQLDirectory) GetSCIMToken(id int64) (SCIMTokenInfo, bool, error) {
	info, err := scanSCIMToken(d.db.QueryRow(scimTokenSelectSQL+` WHERE t.id = ?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return SCIMTokenInfo{}, false, nil
	}
	if err != nil {
		return SCIMTokenInfo{}, false, err
	}
	return info, true, nil
}

// SetSCIMTokenEnabled enables or disables a SCIM token by ID.
func (d *SQLDirectory) SetSCIMTokenEnabled(id int64, enabled bool) (bool, error) {
	flag := 0
	if enabled {
		flag = 1
	}
	res, err := d.db.Exec(`UPDATE scim_tokens SET enabled = ? WHERE id = ?`, flag, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// DeleteSCIMToken permanently revokes a SCIM token by ID.
func (d *SQLDirectory) DeleteSCIMToken(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM scim_tokens WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// AuthenticateSCIMToken verifies a raw SCIM Bearer token and resolves its live scope.
func (d *SQLDirectory) AuthenticateSCIMToken(rawToken string) (SCIMTokenAuth, bool, error) {
	rawToken = strings.TrimSpace(rawToken)
	if !strings.HasPrefix(rawToken, SCIMTokenPrefix) {
		return SCIMTokenAuth{}, false, nil
	}
	hash := hashSCIMToken(rawToken)
	info, err := scanSCIMToken(d.db.QueryRow(scimTokenSelectSQL+` WHERE t.token_hash = ?`, hash).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return SCIMTokenAuth{}, false, nil
	}
	if err != nil {
		return SCIMTokenAuth{}, false, err
	}
	now := time.Now().Unix()
	if !info.Enabled || (info.ExpiresAt > 0 && info.ExpiresAt <= now) {
		return SCIMTokenAuth{}, false, nil
	}
	auth, err := d.buildSCIMTokenAuth(info)
	if err != nil {
		return SCIMTokenAuth{}, false, err
	}
	if _, updErr := d.db.Exec(`UPDATE scim_tokens SET last_used_at = ? WHERE id = ?`, now, info.ID); updErr != nil {
		return SCIMTokenAuth{}, false, updErr
	}
	return auth, true, nil
}

func (d *SQLDirectory) buildSCIMTokenAuth(info SCIMTokenInfo) (SCIMTokenAuth, error) {
	auth := SCIMTokenAuth{
		TokenID:           info.ID,
		TokenName:         info.Name,
		ScopeType:         info.ScopeType,
		ScopeID:           info.ScopeID,
		DefaultDomainID:   info.DefaultDomainID,
		DefaultDomainName: info.DefaultDomainName,
		DeleteMode:        info.DeleteMode,
		AllowedDomainIDs:  map[int64]bool{},
	}
	switch info.ScopeType {
	case SCIMScopeSystem:
		auth.AllDomains = true
		return auth, nil
	case SCIMScopeDomain:
		auth.AllowedDomainIDs[info.ScopeID] = true
		return auth, nil
	case SCIMScopeOrg:
		return d.fillSCIMOrgDomains(auth)
	default:
		return SCIMTokenAuth{}, ErrInvalidSCIMToken
	}
}

func (d *SQLDirectory) fillSCIMOrgDomains(auth SCIMTokenAuth) (authOut SCIMTokenAuth, err error) {
	rows, err := d.db.Query(`SELECT id FROM domains WHERE org_id = ?`, auth.ScopeID)
	if err != nil {
		return SCIMTokenAuth{}, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var did int64
		if err := rows.Scan(&did); err != nil {
			return SCIMTokenAuth{}, err
		}
		auth.AllowedDomainIDs[did] = true
	}
	return auth, rows.Err()
}

// EnsureSCIMUserLink returns the stable SCIM link for userID, creating one if absent.
func (d *SQLDirectory) EnsureSCIMUserLink(userID int64, externalID string) (SCIMUserLink, error) {
	externalID = capString(strings.TrimSpace(externalID), 255)
	link, ok, err := d.getSCIMUserLink(userID)
	if err != nil {
		return SCIMUserLink{}, err
	}
	if ok {
		if externalID != "" && link.ExternalID != externalID {
			return d.TouchSCIMUserLink(userID, externalID, true)
		}
		return link, nil
	}
	scimID, err := newSCIMID()
	if err != nil {
		return SCIMUserLink{}, err
	}
	now := time.Now().Unix()
	if _, err := d.db.Exec(
		`INSERT IGNORE INTO scim_user_links (user_id, scim_id, external_id, created_at, updated_at, version)
		 VALUES (?, ?, ?, ?, ?, 1)`,
		userID, scimID, externalID, now, now,
	); err != nil {
		return SCIMUserLink{}, err
	}
	link, ok, err = d.getSCIMUserLink(userID)
	if err != nil {
		return SCIMUserLink{}, err
	}
	if !ok {
		return SCIMUserLink{}, sql.ErrNoRows
	}
	return link, nil
}

func (d *SQLDirectory) getSCIMUserLink(userID int64) (SCIMUserLink, bool, error) {
	var l SCIMUserLink
	err := d.db.QueryRow(
		`SELECT user_id, scim_id, external_id, created_at, updated_at, version FROM scim_user_links WHERE user_id = ?`,
		userID,
	).Scan(&l.UserID, &l.SCIMID, &l.ExternalID, &l.CreatedAt, &l.UpdatedAt, &l.Version)
	if errors.Is(err, sql.ErrNoRows) {
		return SCIMUserLink{}, false, nil
	}
	return l, err == nil, err
}

// TouchSCIMUserLink bumps version and updated_at on a user's SCIM link.
func (d *SQLDirectory) TouchSCIMUserLink(userID int64, externalID string, updateExternal bool) (SCIMUserLink, error) {
	if _, err := d.EnsureSCIMUserLink(userID, ""); err != nil {
		return SCIMUserLink{}, err
	}
	now := time.Now().Unix()
	if updateExternal {
		ext := capString(strings.TrimSpace(externalID), 255)
		if _, err := d.db.Exec(
			`UPDATE scim_user_links SET external_id = ?, updated_at = ?, version = version + 1 WHERE user_id = ?`,
			ext, now, userID,
		); err != nil {
			return SCIMUserLink{}, err
		}
	} else {
		if _, err := d.db.Exec(
			`UPDATE scim_user_links SET updated_at = ?, version = version + 1 WHERE user_id = ?`,
			now, userID,
		); err != nil {
			return SCIMUserLink{}, err
		}
	}
	link, ok, err := d.getSCIMUserLink(userID)
	if err != nil {
		return SCIMUserLink{}, err
	}
	if !ok {
		return SCIMUserLink{}, sql.ErrNoRows
	}
	return link, nil
}

// LookupSCIMUserBySCIMID resolves a SCIM UUID to its local user and link metadata.
func (d *SQLDirectory) LookupSCIMUserBySCIMID(scimID string) (UserDetail, SCIMUserLink, bool, error) {
	var l SCIMUserLink
	var username string
	err := d.db.QueryRow(
		`SELECT l.user_id, l.scim_id, l.external_id, l.created_at, l.updated_at, l.version, u.username
		   FROM scim_user_links l
		   JOIN users u ON u.id = l.user_id
		  WHERE l.scim_id = ?`,
		strings.TrimSpace(scimID),
	).Scan(&l.UserID, &l.SCIMID, &l.ExternalID, &l.CreatedAt, &l.UpdatedAt, &l.Version, &username)
	if errors.Is(err, sql.ErrNoRows) {
		return UserDetail{}, SCIMUserLink{}, false, nil
	}
	if err != nil {
		return UserDetail{}, SCIMUserLink{}, false, err
	}
	u, ok, err := d.GetUser(username)
	if err != nil || !ok {
		return UserDetail{}, SCIMUserLink{}, false, err
	}
	return u, l, true, nil
}

// ListSCIMUserLinks returns SCIM link rows keyed by user ID.
func (d *SQLDirectory) ListSCIMUserLinks() (out map[int64]SCIMUserLink, err error) {
	out = map[int64]SCIMUserLink{}
	rows, err := d.db.Query(`SELECT user_id, scim_id, external_id, created_at, updated_at, version FROM scim_user_links`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var l SCIMUserLink
		if err := rows.Scan(&l.UserID, &l.SCIMID, &l.ExternalID, &l.CreatedAt, &l.UpdatedAt, &l.Version); err != nil {
			return nil, err
		}
		out[l.UserID] = l
	}
	return out, rows.Err()
}

// EnsureSCIMGroupLink returns the stable SCIM link for mlistID, creating one if absent.
func (d *SQLDirectory) EnsureSCIMGroupLink(mlistID int64, externalID, displayName string) (SCIMGroupLink, error) {
	externalID = capString(strings.TrimSpace(externalID), 255)
	displayName = capString(strings.TrimSpace(displayName), 255)
	link, ok, err := d.getSCIMGroupLink(mlistID)
	if err != nil {
		return SCIMGroupLink{}, err
	}
	if ok {
		return d.syncExistingSCIMGroupLink(link, externalID, displayName)
	}
	return d.insertSCIMGroupLink(mlistID, externalID, displayName)
}

func (d *SQLDirectory) syncExistingSCIMGroupLink(link SCIMGroupLink, externalID, displayName string) (SCIMGroupLink, error) {
	updExt := externalID != "" && link.ExternalID != externalID
	updDisp := displayName != "" && link.DisplayName != displayName
	if updExt || updDisp {
		return d.TouchSCIMGroupLink(link.MListID, externalID, displayName, updExt, updDisp)
	}
	return link, nil
}

func (d *SQLDirectory) insertSCIMGroupLink(mlistID int64, externalID, displayName string) (SCIMGroupLink, error) {
	scimID, err := newSCIMID()
	if err != nil {
		return SCIMGroupLink{}, err
	}
	now := time.Now().Unix()
	if _, err := d.db.Exec(
		`INSERT IGNORE INTO scim_group_links (mlist_id, scim_id, external_id, display_name, created_at, updated_at, version)
		 VALUES (?, ?, ?, ?, ?, ?, 1)`,
		mlistID, scimID, externalID, displayName, now, now,
	); err != nil {
		return SCIMGroupLink{}, err
	}
	link, ok, err := d.getSCIMGroupLink(mlistID)
	if err != nil {
		return SCIMGroupLink{}, err
	}
	if !ok {
		return SCIMGroupLink{}, sql.ErrNoRows
	}
	return link, nil
}

func (d *SQLDirectory) getSCIMGroupLink(mlistID int64) (SCIMGroupLink, bool, error) {
	var l SCIMGroupLink
	err := d.db.QueryRow(
		`SELECT mlist_id, scim_id, external_id, display_name, created_at, updated_at, version FROM scim_group_links WHERE mlist_id = ?`,
		mlistID,
	).Scan(&l.MListID, &l.SCIMID, &l.ExternalID, &l.DisplayName, &l.CreatedAt, &l.UpdatedAt, &l.Version)
	if errors.Is(err, sql.ErrNoRows) {
		return SCIMGroupLink{}, false, nil
	}
	return l, err == nil, err
}

// TouchSCIMGroupLink bumps version and updated_at on a group's SCIM link.
func (d *SQLDirectory) TouchSCIMGroupLink(mlistID int64, externalID, displayName string, updateExternal, updateDisplay bool) (SCIMGroupLink, error) {
	cur, err := d.EnsureSCIMGroupLink(mlistID, "", "")
	if err != nil {
		return SCIMGroupLink{}, err
	}
	if updateExternal {
		cur.ExternalID = capString(strings.TrimSpace(externalID), 255)
	}
	if updateDisplay {
		cur.DisplayName = capString(strings.TrimSpace(displayName), 255)
	}
	now := time.Now().Unix()
	if _, err := d.db.Exec(
		`UPDATE scim_group_links SET external_id = ?, display_name = ?, updated_at = ?, version = version + 1 WHERE mlist_id = ?`,
		cur.ExternalID, cur.DisplayName, now, mlistID,
	); err != nil {
		return SCIMGroupLink{}, err
	}
	link, ok, err := d.getSCIMGroupLink(mlistID)
	if err != nil {
		return SCIMGroupLink{}, err
	}
	if !ok {
		return SCIMGroupLink{}, sql.ErrNoRows
	}
	return link, nil
}

// LookupSCIMGroupBySCIMID resolves a SCIM UUID to its local distribution list and link metadata.
func (d *SQLDirectory) LookupSCIMGroupBySCIMID(scimID string) (MListInfo, int64, SCIMGroupLink, bool, error) {
	var l SCIMGroupLink
	var m MListInfo
	var domainID int64
	err := d.db.QueryRow(
		`SELECT l.mlist_id, l.scim_id, l.external_id, l.display_name, l.created_at, l.updated_at, l.version,
		        ml.id, ml.domain_id, ml.listname, ml.list_type, ml.list_privilege, COALESCE(ml.owner, ''), (ml.externid IS NOT NULL)
		   FROM scim_group_links l
		   JOIN mlists ml ON ml.id = l.mlist_id
		  WHERE l.scim_id = ?`,
		strings.TrimSpace(scimID),
	).Scan(&l.MListID, &l.SCIMID, &l.ExternalID, &l.DisplayName, &l.CreatedAt, &l.UpdatedAt, &l.Version,
		&m.ID, &domainID, &m.Listname, &m.ListType, &m.ListPriv, &m.Owner, &m.LDAPMastered)
	if errors.Is(err, sql.ErrNoRows) {
		return MListInfo{}, 0, SCIMGroupLink{}, false, nil
	}
	if err != nil {
		return MListInfo{}, 0, SCIMGroupLink{}, false, err
	}
	return m, domainID, l, true, nil
}

// ListSCIMGroupLinks returns SCIM group link rows keyed by mlist ID.
func (d *SQLDirectory) ListSCIMGroupLinks() (out map[int64]SCIMGroupLink, err error) {
	out = map[int64]SCIMGroupLink{}
	rows, err := d.db.Query(`SELECT mlist_id, scim_id, external_id, display_name, created_at, updated_at, version FROM scim_group_links`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var l SCIMGroupLink
		if err := rows.Scan(&l.MListID, &l.SCIMID, &l.ExternalID, &l.DisplayName, &l.CreatedAt, &l.UpdatedAt, &l.Version); err != nil {
			return nil, err
		}
		out[l.MListID] = l
	}
	return out, rows.Err()
}

// GetUserByID returns one user's administrative record by numeric ID.
func (d *SQLDirectory) GetUserByID(userID int64) (UserDetail, bool, error) {
	var username string
	err := d.db.QueryRow(`SELECT username FROM users WHERE id = ?`, userID).Scan(&username)
	if errors.Is(err, sql.ErrNoRows) {
		return UserDetail{}, false, nil
	}
	if err != nil {
		return UserDetail{}, false, err
	}
	return d.GetUser(username)
}

// GetMListByID returns a distribution list and its domain ID by numeric ID.
func (d *SQLDirectory) GetMListByID(mlistID int64) (MListInfo, int64, bool, error) {
	var m MListInfo
	var domainID int64
	var modEnabled int
	var modRaw sql.NullString
	err := d.db.QueryRow(
		`SELECT m.id, m.domain_id, m.listname, m.list_type, m.list_privilege, COALESCE(m.owner, ''), (m.externid IS NOT NULL),
		        COALESCE(u.custom_mail_tip, ''), m.moderation_enabled, m.moderators_json
		   FROM mlists m LEFT JOIN users u ON u.username = m.listname
		  WHERE m.id = ?`,
		mlistID,
	).Scan(&m.ID, &domainID, &m.Listname, &m.ListType, &m.ListPriv, &m.Owner, &m.LDAPMastered, &m.CustomMailTip, &modEnabled, &modRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return MListInfo{}, 0, false, nil
	}
	if err != nil {
		return MListInfo{}, 0, false, err
	}
	m.ModerationEnabled = modEnabled != 0
	if mods, mErr := unmarshalModeratorsJSON(modRaw); mErr != nil {
		return MListInfo{}, 0, false, mErr
	} else {
		m.Moderators = mods
	}
	return m, domainID, true, nil
}
