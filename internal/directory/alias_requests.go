package directory

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Self-service alias request policy bounds and approval action key.
const (
	ApprovalActionAliasCreate = "alias_create"

	DefaultAliasReqMaxPending = 5
	MinAliasReqMaxPending     = 1
	MaxAliasReqMaxPending     = 50
	DefaultAliasReqMaxDays    = 365
	MinAliasReqMaxDays        = 1
	MaxAliasReqMaxDays        = 3650
	DefaultAliasReqTTLHours   = 168
	MinAliasReqTTLHours       = 1
	MaxAliasReqTTLHours       = 720
	maxAliasReqReasonLen      = 512
	maxAliasAddrLen           = 254
)

var (
	// ErrInvalidAliasRequestSettings reports out-of-range alias request policy fields.
	ErrInvalidAliasRequestSettings = errors.New("directory: invalid alias request settings")
	// ErrAliasRequestsDisabled reports that self-service alias requests are disabled by policy.
	ErrAliasRequestsDisabled = errors.New("directory: self-service alias requests are disabled")
	// ErrAliasRequestTemporaryDisabled reports temporary alias requests rejected by policy.
	ErrAliasRequestTemporaryDisabled = errors.New("directory: temporary alias requests are disabled")
	// ErrInvalidAliasRequest reports malformed alias address, duration, or reason.
	ErrInvalidAliasRequest = errors.New("directory: invalid alias request")
	// ErrAliasRequestDuplicate reports an existing pending request for the same alias address.
	ErrAliasRequestDuplicate = errors.New("directory: a pending request already exists for this alias")
	// ErrAliasRequestQuotaExceeded reports too many pending requests for one user.
	ErrAliasRequestQuotaExceeded = errors.New("directory: pending alias request limit reached")
	// ErrAliasRequestNotFound reports a missing or unowned alias request.
	ErrAliasRequestNotFound = errors.New("directory: alias request not found")
)

var aliasLocalPartRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9._+-]{0,62}[a-z0-9])?$`)

// AliasRequestSettings holds DB-backed policy for self-service alias requests from Webmail.
type AliasRequestSettings struct {
	Enabled           bool  `json:"enabled"`
	AllowTemporary    bool  `json:"allow_temporary"`
	MaxPendingPerUser int   `json:"max_pending_per_user"`
	MaxTemporaryDays  int   `json:"max_temporary_days"`
	RequestTTLHours   int   `json:"request_ttl_hours"`
	UpdatedAt         int64 `json:"updated_at"`
}

// ApprovalAliasCreatePayload encodes an approved user self-service alias creation.
type ApprovalAliasCreatePayload struct {
	Alias        string `json:"alias"`
	Main         string `json:"main"`
	DomainID     int64  `json:"domain_id"`
	DurationDays int    `json:"duration_days,omitempty"`
	ExpiresAt    int64  `json:"expires_at,omitempty"`
}

// DefaultAliasRequestSettings returns fail-closed defaults for self-service alias requests.
func DefaultAliasRequestSettings() AliasRequestSettings {
	return AliasRequestSettings{
		Enabled:           false,
		AllowTemporary:    true,
		MaxPendingPerUser: DefaultAliasReqMaxPending,
		MaxTemporaryDays:  DefaultAliasReqMaxDays,
		RequestTTLHours:   DefaultAliasReqTTLHours,
	}
}

// ValidateAliasRequestSettings checks numeric bounds before persisting policy.
func ValidateAliasRequestSettings(s AliasRequestSettings) error {
	if s.MaxPendingPerUser < MinAliasReqMaxPending || s.MaxPendingPerUser > MaxAliasReqMaxPending {
		return fmt.Errorf("%w: max_pending_per_user must be %d..%d", ErrInvalidAliasRequestSettings, MinAliasReqMaxPending, MaxAliasReqMaxPending)
	}
	if s.MaxTemporaryDays < MinAliasReqMaxDays || s.MaxTemporaryDays > MaxAliasReqMaxDays {
		return fmt.Errorf("%w: max_temporary_days must be %d..%d", ErrInvalidAliasRequestSettings, MinAliasReqMaxDays, MaxAliasReqMaxDays)
	}
	if s.RequestTTLHours < MinAliasReqTTLHours || s.RequestTTLHours > MaxAliasReqTTLHours {
		return fmt.Errorf("%w: request_ttl_hours must be %d..%d", ErrInvalidAliasRequestSettings, MinAliasReqTTLHours, MaxAliasReqTTLHours)
	}
	return nil
}

// GetAliasRequestSettings reads the singleton self-service alias request policy row.
func (d *SQLDirectory) GetAliasRequestSettings() (AliasRequestSettings, bool, error) {
	var s AliasRequestSettings
	var enabled, allowTemp int
	err := d.db.QueryRow(
		`SELECT enabled, allow_temporary, max_pending_per_user, max_temporary_days, request_ttl_hours, updated_at
		   FROM alias_request_settings WHERE id = 1`,
	).Scan(&enabled, &allowTemp, &s.MaxPendingPerUser, &s.MaxTemporaryDays, &s.RequestTTLHours, &s.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultAliasRequestSettings(), false, nil
	}
	if err != nil {
		return AliasRequestSettings{}, false, err
	}
	s.Enabled = enabled != 0
	s.AllowTemporary = allowTemp != 0
	return s, true, nil
}

// SetAliasRequestSettings validates and persists the singleton alias request policy row.
func (d *SQLDirectory) SetAliasRequestSettings(s AliasRequestSettings) error {
	if err := ValidateAliasRequestSettings(s); err != nil {
		return err
	}
	_, err := d.db.Exec(
		`INSERT INTO alias_request_settings
		   (id, enabled, allow_temporary, max_pending_per_user, max_temporary_days, request_ttl_hours, updated_at)
		 VALUES (1, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   enabled = VALUES(enabled),
		   allow_temporary = VALUES(allow_temporary),
		   max_pending_per_user = VALUES(max_pending_per_user),
		   max_temporary_days = VALUES(max_temporary_days),
		   request_ttl_hours = VALUES(request_ttl_hours),
		   updated_at = VALUES(updated_at)`,
		boolInt(s.Enabled), boolInt(s.AllowTemporary), s.MaxPendingPerUser,
		s.MaxTemporaryDays, s.RequestTTLHours, time.Now().Unix(),
	)
	return err
}

func (d *SQLDirectory) effectiveAliasRequestSettings() (AliasRequestSettings, error) {
	s, found, err := d.GetAliasRequestSettings()
	if err != nil {
		return AliasRequestSettings{}, err
	}
	if !found {
		return DefaultAliasRequestSettings(), nil
	}
	return s, nil
}

func normalizeRequestedAlias(raw string) (string, error) {
	addr := strings.ToLower(strings.TrimSpace(raw))
	if addr == "" || len(addr) > maxAliasAddrLen || strings.ContainsAny(addr, " \t\r\n<>\"'\\;,") {
		return "", fmt.Errorf("%w: invalid alias address", ErrInvalidAliasRequest)
	}
	local, domain, ok := strings.Cut(addr, "@")
	if !ok || strings.Contains(domain, "@") || domain == "" || !strings.Contains(domain, ".") {
		return "", fmt.Errorf("%w: alias must include a valid domain", ErrInvalidAliasRequest)
	}
	if strings.Contains(local, "..") || !aliasLocalPartRe.MatchString(local) {
		return "", fmt.Errorf("%w: invalid alias local part", ErrInvalidAliasRequest)
	}
	return addr, nil
}

func validateAliasRequestDuration(days int, cfg AliasRequestSettings) error {
	if days < 0 {
		return fmt.Errorf("%w: duration_days cannot be negative", ErrInvalidAliasRequest)
	}
	if days == 0 {
		return nil
	}
	if !cfg.AllowTemporary {
		return ErrAliasRequestTemporaryDisabled
	}
	if days > cfg.MaxTemporaryDays {
		return fmt.Errorf("%w: duration_days exceeds limit %d", ErrInvalidAliasRequest, cfg.MaxTemporaryDays)
	}
	return nil
}

func (d *SQLDirectory) aliasDomainScope(domain string) (domainID, orgID int64, err error) {
	err = d.db.QueryRow(
		`SELECT id, org_id FROM domains WHERE domainname = ?`,
		strings.ToLower(strings.TrimSpace(domain)),
	).Scan(&domainID, &orgID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, ErrAliasNotLocal
	}
	return domainID, orgID, err
}

// ListAllowedAliasRequestDomains returns the domains where username may request an alias
// (own domain plus same-organization domains when org_id is non-zero).
func (d *SQLDirectory) ListAllowedAliasRequestDomains(username string) (out []string, err error) {
	owner, err := d.lookupMaskedOwner(username)
	if err != nil {
		return nil, err
	}
	rows, err := d.db.Query(
		`SELECT d.domainname
		   FROM domains d, domains m
		  WHERE m.id = ?
		    AND d.domain_status = 0
		    AND (d.id = m.id OR (d.org_id <> 0 AND d.org_id = m.org_id))
		  ORDER BY d.domainname ASC`,
		owner.domainID,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = make([]string, 0)
	for rows.Next() {
		var name string
		if sErr := rows.Scan(&name); sErr != nil {
			return nil, sErr
		}
		out = append(out, strings.ToLower(strings.TrimSpace(name)))
	}
	return out, rows.Err()
}

// SweepExpiredAliases deletes aliases whose expires_at timestamp has passed.
func (d *SQLDirectory) SweepExpiredAliases(now time.Time) (int64, error) {
	res, err := d.db.Exec(
		`DELETE FROM aliases WHERE expires_at > 0 AND expires_at <= ?`,
		now.Unix(),
	)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// CreateAliasWithExpiry inserts a permanent (expiresAt == 0) or temporary alias mapping.
func (d *SQLDirectory) CreateAliasWithExpiry(aliasname, mainname string, expiresAt int64) error {
	alias := strings.ToLower(strings.TrimSpace(aliasname))
	main := strings.ToLower(strings.TrimSpace(mainname))
	if expiresAt < 0 {
		return fmt.Errorf("%w: negative expires_at", ErrInvalidAliasRequest)
	}
	if _, err := d.SweepExpiredAliases(time.Now()); err != nil {
		return err
	}
	if err := checkAlias(d.db, alias, main); err != nil {
		return err
	}
	res, err := d.db.Exec(`INSERT INTO aliases (aliasname, mainname, expires_at, valid_since) VALUES (?, ?, ?, ?)`, alias, main, expiresAt, time.Now().Unix())
	if err != nil || res == nil {
		return err
	}
	return nil
}

// ListAliasDetailsFor returns active aliases owned by username along with their optional expiry.
func (d *SQLDirectory) ListAliasDetailsFor(username string) (out []AliasInfo, err error) {
	rows, err := d.db.Query(
		`SELECT id, aliasname, mainname, expires_at FROM aliases
		  WHERE mainname = ? AND (expires_at = 0 OR expires_at > ?)
		  ORDER BY aliasname ASC`,
		strings.ToLower(strings.TrimSpace(username)), time.Now().Unix(),
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = make([]AliasInfo, 0)
	for rows.Next() {
		var ai AliasInfo
		if sErr := rows.Scan(&ai.ID, &ai.Alias, &ai.Main, &ai.ExpiresAt); sErr != nil {
			return nil, sErr
		}
		out = append(out, ai)
	}
	return out, rows.Err()
}

func (d *SQLDirectory) checkAliasRequestQueueLimits(tx *sql.Tx, userID int64, alias string, maxPending int) error {
	var dup int
	if err := tx.QueryRow(
		`SELECT COUNT(*) FROM admin_approval_requests
		  WHERE action = ? AND status = ? AND LOWER(target_label) = ?`,
		ApprovalActionAliasCreate, ApprovalStatusPending, alias,
	).Scan(&dup); err != nil {
		return err
	}
	if dup > 0 {
		return ErrAliasRequestDuplicate
	}
	var count int
	if err := tx.QueryRow(
		`SELECT COUNT(*) FROM admin_approval_requests
		  WHERE action = ? AND status = ? AND requested_by_user_id = ?`,
		ApprovalActionAliasCreate, ApprovalStatusPending, userID,
	).Scan(&count); err != nil {
		return err
	}
	if count >= maxPending {
		return ErrAliasRequestQuotaExceeded
	}
	return nil
}

func insertAliasApprovalRow(tx *sql.Tx, owner maskedOwner, scopeDomainID, scopeOrgID int64, alias, reason string, durationDays int, cfg AliasRequestSettings, now time.Time) (ApprovalRequest, error) {
	payloadBytes, err := json.Marshal(ApprovalAliasCreatePayload{
		Alias: alias, Main: owner.username, DomainID: scopeDomainID, DurationDays: durationDays,
	})
	if err != nil {
		return ApprovalRequest{}, err
	}
	createdAt := now.Unix()
	expiresAt := now.Add(time.Duration(cfg.RequestTTLHours) * time.Hour).Unix()
	res, err := tx.Exec(
		`INSERT INTO admin_approval_requests
		   (action, setting_key, target_type, target_label, scope_domain_id, scope_org_id,
		    payload_json, reason, status, requested_by_user_id, requested_by_login,
		    decided_by_login, decision_note, result_json, error_text, created_at, updated_at, expires_at)
		 VALUES (?, ?, 'alias', ?, ?, ?, ?, ?, ?, ?, ?, '', '', '', '', ?, ?, ?)`,
		ApprovalActionAliasCreate, ApprovalActionAliasCreate, alias, scopeDomainID, scopeOrgID,
		string(payloadBytes), reason, ApprovalStatusPending, owner.userID, owner.username,
		createdAt, createdAt, expiresAt,
	)
	if err != nil {
		return ApprovalRequest{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return ApprovalRequest{}, err
	}
	return ApprovalRequest{
		ID: id, Action: ApprovalActionAliasCreate, SettingKey: ApprovalActionAliasCreate,
		TargetType: "alias", TargetLabel: alias, ScopeDomainID: scopeDomainID, ScopeOrgID: scopeOrgID,
		PayloadJSON: string(payloadBytes), Reason: reason, Status: ApprovalStatusPending,
		RequestedByUserID: owner.userID, RequestedByLogin: owner.username,
		CreatedAt: createdAt, UpdatedAt: createdAt, ExpiresAt: expiresAt,
	}, nil
}

func (d *SQLDirectory) validateAliasRequestInput(username, rawAlias, rawReason string, durationDays int) (maskedOwner, string, string, AliasRequestSettings, error) {
	cfg, err := d.effectiveAliasRequestSettings()
	if err != nil {
		return maskedOwner{}, "", "", AliasRequestSettings{}, err
	}
	if !cfg.Enabled {
		return maskedOwner{}, "", "", AliasRequestSettings{}, ErrAliasRequestsDisabled
	}
	if err := validateAliasRequestDuration(durationDays, cfg); err != nil {
		return maskedOwner{}, "", "", AliasRequestSettings{}, err
	}
	alias, err := normalizeRequestedAlias(rawAlias)
	if err != nil {
		return maskedOwner{}, "", "", AliasRequestSettings{}, err
	}
	reason := strings.TrimSpace(rawReason)
	if len([]rune(reason)) > maxAliasReqReasonLen {
		return maskedOwner{}, "", "", AliasRequestSettings{}, fmt.Errorf("%w: reason exceeds %d characters", ErrInvalidAliasRequest, maxAliasReqReasonLen)
	}
	owner, err := d.lookupMaskedOwner(username)
	if err != nil {
		return maskedOwner{}, "", "", AliasRequestSettings{}, ErrAliasRequestNotFound
	}
	return owner, alias, reason, cfg, nil
}

func checkAliasRequestAllowed(tx *sql.Tx, alias, main string) error {
	// Enforce org scope before collision checks so users cannot probe addresses in other orgs.
	if err := checkAliasDomain(tx, alias); err != nil {
		return err
	}
	if err := checkAliasInOrg(tx, alias, main); err != nil {
		return err
	}
	return checkAlias(tx, alias, main)
}

// SubmitAliasRequest validates and queues a Webmail self-service alias request
// in admin_approval_requests for DomainAdmin/OrgAdmin/SystemAdmin approval.
func (d *SQLDirectory) SubmitAliasRequest(username, rawAlias, rawReason string, durationDays int) (out ApprovalRequest, err error) {
	owner, alias, reason, cfg, err := d.validateAliasRequestInput(username, rawAlias, rawReason, durationDays)
	if err != nil {
		return ApprovalRequest{}, err
	}
	now := time.Now()
	if _, err := d.ExpireDueApprovalRequests(now); err != nil {
		return ApprovalRequest{}, err
	}
	if _, err := d.SweepExpiredAliases(now); err != nil {
		return ApprovalRequest{}, err
	}
	tx, err := d.db.Begin()
	if err != nil {
		return ApprovalRequest{}, err
	}
	defer rollbackTx(tx, &err)
	if err := checkAliasRequestAllowed(tx, alias, owner.username); err != nil {
		return ApprovalRequest{}, err
	}
	if err := d.checkAliasRequestQueueLimits(tx, owner.userID, alias, cfg.MaxPendingPerUser); err != nil {
		return ApprovalRequest{}, err
	}
	scopeDomainID, scopeOrgID, err := d.aliasDomainScope(AddressDomain(alias))
	if err != nil {
		return ApprovalRequest{}, err
	}
	out, err = insertAliasApprovalRow(tx, owner, scopeDomainID, scopeOrgID, alias, reason, durationDays, cfg, now)
	if err != nil {
		return ApprovalRequest{}, err
	}
	if err := tx.Commit(); err != nil {
		return ApprovalRequest{}, err
	}
	return out, nil
}

// ListAliasRequestsForUser returns alias_create approval requests created by username.
func (d *SQLDirectory) ListAliasRequestsForUser(username string) (out []ApprovalRequest, err error) {
	if _, err = d.ExpireDueApprovalRequests(time.Now()); err != nil {
		return nil, err
	}
	owner, err := d.lookupMaskedOwner(username)
	if err != nil {
		return nil, ErrAliasRequestNotFound
	}
	rows, err := d.db.Query(
		`SELECT `+approvalSelectCols+` FROM admin_approval_requests
		  WHERE action = ? AND requested_by_user_id = ?
		  ORDER BY id DESC LIMIT 100`,
		ApprovalActionAliasCreate, owner.userID,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = make([]ApprovalRequest, 0)
	for rows.Next() {
		item, sErr := scanApprovalRequest(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// CancelUserAliasRequest cancels a pending alias_create request owned by username.
func (d *SQLDirectory) CancelUserAliasRequest(id int64, username, note string) (ApprovalRequest, error) {
	owner, err := d.lookupMaskedOwner(username)
	if err != nil {
		return ApprovalRequest{}, ErrAliasRequestNotFound
	}
	cur, found, err := d.GetApprovalRequest(id)
	if err != nil {
		return ApprovalRequest{}, err
	}
	if !found || cur.Action != ApprovalActionAliasCreate || cur.RequestedByUserID != owner.userID {
		return ApprovalRequest{}, ErrAliasRequestNotFound
	}
	return d.CancelApprovalRequest(id, owner.userID, owner.username, false, note, time.Now())
}
