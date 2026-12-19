package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Grant type and lifecycle status constants for expiring_grants.
const (
	GrantTypeForward      = "forward"
	GrantTypeDelegate     = "delegate"
	GrantTypeSendAs       = "send_as"
	GrantTypeSendOnBehalf = "send_on_behalf"

	GrantStatusActive  = "active"
	GrantStatusExpired = "expired"
	GrantStatusRevoked = "revoked"
)

// Policy bounds for expiring grant settings.
const (
	DefaultPreExpiryWarningHours = 24
	MaxPreExpiryWarningHours     = 720
	MaxConfiguredGrantDays       = 3650
)

// ExpiringGrantSettings stores database-backed defaults and guardrails for
// expiring forwards and temporary mailbox grants.
type ExpiringGrantSettings struct {
	NotificationsEnabled         bool   `json:"notifications_enabled"`
	PreExpiryWarningHours        int    `json:"pre_expiry_warning_hours"`
	MaxForwardDays               int    `json:"max_forward_days"`
	MaxDelegateDays              int    `json:"max_delegate_days"`
	RequireExpiryExternalForward bool   `json:"require_expiry_external_forward"`
	AllowUserSelfForward         bool   `json:"allow_user_self_forward"`
	AllowUserExternalForward     bool   `json:"allow_user_external_forward"`
	UpdatedAt                    int64  `json:"updated_at"`
	UpdatedBy                    string `json:"updated_by"`
}

// ExpiringGrant tracks one expiring forward, delegate, send-as, or send-on-behalf grant.
type ExpiringGrant struct {
	ID                int64  `json:"id"`
	OwnerUsername     string `json:"owner_username"`
	DomainID          int64  `json:"domain_id"`
	GrantType         string `json:"grant_type"`
	Target            string `json:"target"`
	ForwardType       int    `json:"forward_type"`
	Reason            string `json:"reason"`
	Status            string `json:"status"`
	ExpiresAt         int64  `json:"expires_at"`
	PreNotifiedAt     int64  `json:"pre_notified_at"`
	ExpiredNotifiedAt int64  `json:"expired_notified_at"`
	RevokedAt         int64  `json:"revoked_at"`
	RevokedBy         string `json:"revoked_by"`
	LastError         string `json:"last_error"`
	CreatedBy         string `json:"created_by"`
	CreatedAt         int64  `json:"created_at"`
	UpdatedAt         int64  `json:"updated_at"`
}

// ExpiringGrantFilter scopes ListExpiringGrants queries.
type ExpiringGrantFilter struct {
	OwnerUsername string
	DomainIDs     []int64
	GrantType     string
	Status        string
	Limit         int
}

// ForwardOptions carries optional expiry metadata when persisting a forward rule.
type ForwardOptions struct {
	ExpiresAt int64
	Note      string
	CreatedBy string
}

// DefaultExpiringGrantSettings returns the safe backward-compatible defaults.
func DefaultExpiringGrantSettings() ExpiringGrantSettings {
	return ExpiringGrantSettings{
		NotificationsEnabled:         true,
		PreExpiryWarningHours:        DefaultPreExpiryWarningHours,
		MaxForwardDays:               0,
		MaxDelegateDays:              0,
		RequireExpiryExternalForward: false,
		AllowUserSelfForward:         true,
		AllowUserExternalForward:     false,
	}
}

// ValidGrantType reports whether t is a supported expiring grant kind.
func ValidGrantType(t string) bool {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case GrantTypeForward, GrantTypeDelegate, GrantTypeSendAs, GrantTypeSendOnBehalf:
		return true
	}
	return false
}

// ValidateExpiringGrantSettings bounds numeric policy knobs.
func ValidateExpiringGrantSettings(s ExpiringGrantSettings) error {
	if s.PreExpiryWarningHours < 0 || s.PreExpiryWarningHours > MaxPreExpiryWarningHours {
		return fmt.Errorf("directory: pre_expiry_warning_hours must be between 0 and %d", MaxPreExpiryWarningHours)
	}
	if s.MaxForwardDays < 0 || s.MaxForwardDays > MaxConfiguredGrantDays {
		return fmt.Errorf("directory: max_forward_days must be between 0 and %d", MaxConfiguredGrantDays)
	}
	if s.MaxDelegateDays < 0 || s.MaxDelegateDays > MaxConfiguredGrantDays {
		return fmt.Errorf("directory: max_delegate_days must be between 0 and %d", MaxConfiguredGrantDays)
	}
	return nil
}

// ValidateExpiringGrantPolicy checks expiry requirements and maximum duration
// guardrails for one forward or delegate/send grant against policy.
func ValidateExpiringGrantPolicy(s ExpiringGrantSettings, grantType string, isExternal bool, expiresAt, nowUnix int64, selfService bool) error {
	gt := strings.ToLower(strings.TrimSpace(grantType))
	if gt == GrantTypeForward {
		return validateForwardPolicy(s, isExternal, expiresAt, nowUnix, selfService)
	}
	return validateDelegatePolicy(s, expiresAt, nowUnix)
}

func validateForwardPolicy(s ExpiringGrantSettings, isExternal bool, expiresAt, nowUnix int64, selfService bool) error {
	if err := validateSelfForwardAccess(s, isExternal, selfService); err != nil {
		return err
	}
	if isExternal && s.RequireExpiryExternalForward && expiresAt <= 0 {
		return errors.New("directory: external forwarding requires an expiry timestamp")
	}
	if expiresAt > 0 && expiresAt <= nowUnix {
		return errors.New("directory: expiry timestamp must be in the future")
	}
	if s.MaxForwardDays > 0 {
		return checkMaxDuration(expiresAt, nowUnix, s.MaxForwardDays, "forward")
	}
	return nil
}

func validateSelfForwardAccess(s ExpiringGrantSettings, isExternal, selfService bool) error {
	if !selfService {
		return nil
	}
	if !s.AllowUserSelfForward {
		return errors.New("directory: self-service forwarding is disabled by policy")
	}
	if isExternal && !s.AllowUserExternalForward {
		return errors.New("directory: external self-service forwarding is disabled by policy")
	}
	return nil
}

func validateDelegatePolicy(s ExpiringGrantSettings, expiresAt, nowUnix int64) error {
	if expiresAt > 0 && expiresAt <= nowUnix {
		return errors.New("directory: expiry timestamp must be in the future")
	}
	if s.MaxDelegateDays > 0 {
		return checkMaxDuration(expiresAt, nowUnix, s.MaxDelegateDays, "delegate")
	}
	return nil
}

func checkMaxDuration(expiresAt, nowUnix int64, maxDays int, label string) error {
	if expiresAt <= 0 {
		return fmt.Errorf("directory: %s policy requires an expiry within %d day(s)", label, maxDays)
	}
	limit := nowUnix + int64(maxDays)*86400
	if expiresAt > limit {
		return fmt.Errorf("directory: %s expiry exceeds maximum allowed %d day(s)", label, maxDays)
	}
	return nil
}

// GetExpiringGrantSettings reads the singleton policy row or returns defaults.
func (d *SQLDirectory) GetExpiringGrantSettings() (ExpiringGrantSettings, error) {
	s := DefaultExpiringGrantSettings()
	var notif, reqExt, allowSelf, allowExt int
	err := d.db.QueryRow(`
SELECT notifications_enabled, pre_expiry_warning_hours, max_forward_days, max_delegate_days,
       require_expiry_external_forward, allow_user_self_forward, allow_user_external_forward,
       updated_at, updated_by
  FROM expiring_grant_settings WHERE id = 1`).Scan(
		&notif, &s.PreExpiryWarningHours, &s.MaxForwardDays, &s.MaxDelegateDays,
		&reqExt, &allowSelf, &allowExt, &s.UpdatedAt, &s.UpdatedBy,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return s, nil
	}
	if err != nil {
		return ExpiringGrantSettings{}, err
	}
	s.NotificationsEnabled = notif != 0
	s.RequireExpiryExternalForward = reqExt != 0
	s.AllowUserSelfForward = allowSelf != 0
	s.AllowUserExternalForward = allowExt != 0
	return s, nil
}

// SetExpiringGrantSettings validates and persists the singleton policy row.
func (d *SQLDirectory) SetExpiringGrantSettings(s ExpiringGrantSettings, actor string) error {
	if err := ValidateExpiringGrantSettings(s); err != nil {
		return err
	}
	now := time.Now().UTC().Unix()
	actor = truncateGrantASCII(strings.TrimSpace(actor), 320)
	_, err := d.db.Exec(`
INSERT INTO expiring_grant_settings (
	id, notifications_enabled, pre_expiry_warning_hours, max_forward_days, max_delegate_days,
	require_expiry_external_forward, allow_user_self_forward, allow_user_external_forward,
	updated_at, updated_by
) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON DUPLICATE KEY UPDATE
	notifications_enabled = VALUES(notifications_enabled),
	pre_expiry_warning_hours = VALUES(pre_expiry_warning_hours),
	max_forward_days = VALUES(max_forward_days),
	max_delegate_days = VALUES(max_delegate_days),
	require_expiry_external_forward = VALUES(require_expiry_external_forward),
	allow_user_self_forward = VALUES(allow_user_self_forward),
	allow_user_external_forward = VALUES(allow_user_external_forward),
	updated_at = VALUES(updated_at),
	updated_by = VALUES(updated_by)`,
		boolInt(s.NotificationsEnabled), s.PreExpiryWarningHours, s.MaxForwardDays, s.MaxDelegateDays,
		boolInt(s.RequireExpiryExternalForward), boolInt(s.AllowUserSelfForward), boolInt(s.AllowUserExternalForward),
		now, actor,
	)
	return err
}

// SetForwardWithOptions persists a forward directive with optional expiry metadata
// and keeps expiring_grants synchronized. An empty destination clears the forward
// and revokes any active forward grant row for the user.
func (d *SQLDirectory) SetForwardWithOptions(username string, forwardType int, destination string, opts ForwardOptions) (bool, error) {
	username = strings.ToLower(strings.TrimSpace(username))
	destination = strings.ToLower(strings.TrimSpace(destination))
	if err := validateForwardInput(forwardType, destination); err != nil {
		return false, err
	}
	domainID, found, err := d.lookupUserDomainID(username)
	if err != nil || !found {
		return false, err
	}
	if destination == "" {
		return true, d.clearForwardTx(username)
	}
	return true, d.upsertForwardTx(username, domainID, forwardType, destination, opts)
}

func validateForwardInput(forwardType int, destination string) error {
	if destination == "" {
		return nil
	}
	if forwardType != ForwardCC && forwardType != ForwardRedirect {
		return fmt.Errorf("directory: invalid forward type %d", forwardType)
	}
	return ValidateForwardDestination(destination)
}

func (d *SQLDirectory) lookupUserDomainID(username string) (int64, bool, error) {
	var domainID int64
	err := d.db.QueryRow(`SELECT domain_id FROM users WHERE username = ?`, username).Scan(&domainID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return domainID, true, nil
}

func (d *SQLDirectory) clearForwardTx(username string) (err error) {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	now := time.Now().UTC().Unix()
	if _, err := tx.Exec(`DELETE FROM forwards WHERE username = ?`, username); err != nil {
		return err
	}
	if _, err := tx.Exec(
		`UPDATE expiring_grants SET status = ?, revoked_at = ?, updated_at = ?
		  WHERE owner_username = ? AND grant_type = ? AND status = ?`,
		GrantStatusRevoked, now, now, username, GrantTypeForward, GrantStatusActive,
	); err != nil {
		return err
	}
	return tx.Commit()
}

func (d *SQLDirectory) upsertForwardTx(username string, domainID int64, forwardType int, destination string, opts ForwardOptions) (err error) {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	now := time.Now().UTC().Unix()
	note := truncateRunes(strings.TrimSpace(opts.Note), 512)
	createdBy := truncateGrantASCII(strings.ToLower(strings.TrimSpace(opts.CreatedBy)), 320)
	if _, err := tx.Exec(
		`INSERT INTO forwards (username, forward_type, destination, expires_at, note, created_by, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   forward_type = VALUES(forward_type),
		   destination = VALUES(destination),
		   expires_at = VALUES(expires_at),
		   note = VALUES(note),
		   created_by = VALUES(created_by),
		   updated_at = VALUES(updated_at)`,
		username, forwardType, destination, opts.ExpiresAt, note, createdBy, now,
	); err != nil {
		return err
	}
	if err := syncForwardGrantTx(tx, username, domainID, forwardType, destination, opts, note, createdBy, now); err != nil {
		return err
	}
	return tx.Commit()
}

func syncForwardGrantTx(tx *sql.Tx, username string, domainID int64, forwardType int, destination string, opts ForwardOptions, note, createdBy string, now int64) error {
	if _, err := tx.Exec(
		`UPDATE expiring_grants SET status = ?, revoked_at = ?, updated_at = ?
		  WHERE owner_username = ? AND grant_type = ? AND status = ?`,
		GrantStatusRevoked, now, now, username, GrantTypeForward, GrantStatusActive,
	); err != nil {
		return err
	}
	if opts.ExpiresAt <= 0 {
		return nil
	}
	_, err := tx.Exec(
		`INSERT INTO expiring_grants (
			owner_username, domain_id, grant_type, target, forward_type, reason, status,
			expires_at, created_by, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		username, domainID, GrantTypeForward, destination, forwardType, note, GrantStatusActive,
		opts.ExpiresAt, createdBy, now, now,
	)
	return err
}

// ClearForwardIfMatches removes a user's forward row only when its destination
// still matches target (and when expectedExpiry > 0, its expires_at matches),
// preventing an expiring worker from deleting a newer replacement forward.
func (d *SQLDirectory) ClearForwardIfMatches(username, target string, expectedExpiry int64) (bool, error) {
	username = strings.ToLower(strings.TrimSpace(username))
	target = strings.ToLower(strings.TrimSpace(target))
	res, err := d.db.Exec(
		`DELETE FROM forwards WHERE username = ? AND LOWER(destination) = ? AND (expires_at = ? OR expires_at = 0)`,
		username, target, expectedExpiry,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// UpsertExpiringGrant revokes any prior active grant for the same owner, type,
// and target, then inserts a new active expiring grant row.
func (d *SQLDirectory) UpsertExpiringGrant(in ExpiringGrant) (ExpiringGrant, error) {
	clean, err := normalizeExpiringGrant(in)
	if err != nil {
		return ExpiringGrant{}, err
	}
	if clean.DomainID <= 0 {
		domID, found, lErr := d.lookupUserDomainID(clean.OwnerUsername)
		if lErr != nil {
			return ExpiringGrant{}, lErr
		}
		if !found {
			return ExpiringGrant{}, fmt.Errorf("directory: user %q not found", clean.OwnerUsername)
		}
		clean.DomainID = domID
	}
	return d.insertExpiringGrantTx(clean)
}

func normalizeExpiringGrant(in ExpiringGrant) (ExpiringGrant, error) {
	owner := strings.ToLower(strings.TrimSpace(in.OwnerUsername))
	target := strings.ToLower(strings.TrimSpace(in.Target))
	gt := strings.ToLower(strings.TrimSpace(in.GrantType))
	if owner == "" || target == "" {
		return ExpiringGrant{}, errors.New("directory: owner and target are required")
	}
	if !ValidGrantType(gt) {
		return ExpiringGrant{}, fmt.Errorf("directory: invalid grant type %q", in.GrantType)
	}
	if in.ExpiresAt <= 0 {
		return ExpiringGrant{}, errors.New("directory: expires_at must be positive")
	}
	now := time.Now().UTC().Unix()
	return ExpiringGrant{
		OwnerUsername: owner,
		DomainID:      in.DomainID,
		GrantType:     gt,
		Target:        target,
		ForwardType:   in.ForwardType,
		Reason:        truncateRunes(strings.TrimSpace(in.Reason), 512),
		Status:        GrantStatusActive,
		ExpiresAt:     in.ExpiresAt,
		CreatedBy:     truncateGrantASCII(strings.ToLower(strings.TrimSpace(in.CreatedBy)), 320),
		CreatedAt:     now,
		UpdatedAt:     now,
	}, nil
}

func (d *SQLDirectory) insertExpiringGrantTx(g ExpiringGrant) (out ExpiringGrant, err error) {
	tx, err := d.db.Begin()
	if err != nil {
		return ExpiringGrant{}, err
	}
	defer rollbackTx(tx, &err)
	if _, err := tx.Exec(
		`UPDATE expiring_grants SET status = ?, revoked_at = ?, updated_at = ?
		  WHERE owner_username = ? AND grant_type = ? AND target = ? AND status = ?`,
		GrantStatusRevoked, g.UpdatedAt, g.UpdatedAt, g.OwnerUsername, g.GrantType, g.Target, GrantStatusActive,
	); err != nil {
		return ExpiringGrant{}, err
	}
	res, err := tx.Exec(
		`INSERT INTO expiring_grants (
			owner_username, domain_id, grant_type, target, forward_type, reason, status,
			expires_at, created_by, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		g.OwnerUsername, g.DomainID, g.GrantType, g.Target, g.ForwardType, g.Reason, GrantStatusActive,
		g.ExpiresAt, g.CreatedBy, g.CreatedAt, g.UpdatedAt,
	)
	if err != nil {
		return ExpiringGrant{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return ExpiringGrant{}, err
	}
	if err := tx.Commit(); err != nil {
		return ExpiringGrant{}, err
	}
	g.ID = id
	return g, nil
}

const expiringGrantCols = `id, owner_username, domain_id, grant_type, target, forward_type, reason, status,
	expires_at, pre_notified_at, expired_notified_at, revoked_at, revoked_by, last_error, created_by, created_at, updated_at`

func scanExpiringGrant(sc interface{ Scan(...any) error }) (ExpiringGrant, error) {
	var g ExpiringGrant
	err := sc.Scan(
		&g.ID, &g.OwnerUsername, &g.DomainID, &g.GrantType, &g.Target, &g.ForwardType,
		&g.Reason, &g.Status, &g.ExpiresAt, &g.PreNotifiedAt, &g.ExpiredNotifiedAt,
		&g.RevokedAt, &g.RevokedBy, &g.LastError, &g.CreatedBy, &g.CreatedAt, &g.UpdatedAt,
	)
	return g, err
}

// GetExpiringGrant loads one expiring grant row by ID.
func (d *SQLDirectory) GetExpiringGrant(id int64) (ExpiringGrant, bool, error) {
	g, err := scanExpiringGrant(d.db.QueryRow(`SELECT `+expiringGrantCols+` FROM expiring_grants WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return ExpiringGrant{}, false, nil
	}
	if err != nil {
		return ExpiringGrant{}, false, err
	}
	return g, true, nil
}

// ListExpiringGrants queries expiring grant rows with optional filters.
func (d *SQLDirectory) ListExpiringGrants(f ExpiringGrantFilter) ([]ExpiringGrant, error) {
	query, args := buildExpiringGrantQuery(f)
	return d.queryExpiringGrants(query, args...)
}

func buildExpiringGrantQuery(f ExpiringGrantFilter) (string, []any) {
	var conds []string
	var args []any
	if owner := strings.ToLower(strings.TrimSpace(f.OwnerUsername)); owner != "" {
		conds = append(conds, `owner_username = ?`)
		args = append(args, owner)
	}
	if gt := strings.ToLower(strings.TrimSpace(f.GrantType)); gt != "" {
		conds = append(conds, `grant_type = ?`)
		args = append(args, gt)
	}
	if st := strings.ToLower(strings.TrimSpace(f.Status)); st != "" {
		conds = append(conds, `status = ?`)
		args = append(args, st)
	}
	if len(f.DomainIDs) > 0 {
		placeholders := make([]string, len(f.DomainIDs))
		for i, id := range f.DomainIDs {
			placeholders[i] = "?"
			args = append(args, id)
		}
		conds = append(conds, `domain_id IN (`+strings.Join(placeholders, ",")+`)`)
	}
	q := `SELECT ` + expiringGrantCols + ` FROM expiring_grants`
	if len(conds) > 0 {
		q += ` WHERE ` + strings.Join(conds, ` AND `)
	}
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	q += ` ORDER BY status = 'active' DESC, expires_at ASC, id DESC LIMIT ?`
	args = append(args, limit)
	return q, args
}

func (d *SQLDirectory) queryExpiringGrants(query string, args ...any) (out []ExpiringGrant, err error) {
	rows, err := d.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		g, sErr := scanExpiringGrant(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// ListDueExpiringGrants returns active grants whose expires_at <= nowUnix.
func (d *SQLDirectory) ListDueExpiringGrants(nowUnix int64, limit int) ([]ExpiringGrant, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	return d.queryExpiringGrants(
		`SELECT `+expiringGrantCols+` FROM expiring_grants
		  WHERE status = ? AND expires_at <= ? ORDER BY expires_at ASC, id ASC LIMIT ?`,
		GrantStatusActive, nowUnix, limit,
	)
}

// ListPreExpiryWarningGrants returns active, un-notified grants inside the warning window.
func (d *SQLDirectory) ListPreExpiryWarningGrants(nowUnix, windowEndUnix int64, limit int) ([]ExpiringGrant, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	return d.queryExpiringGrants(
		`SELECT `+expiringGrantCols+` FROM expiring_grants
		  WHERE status = ? AND pre_notified_at = 0 AND expires_at > ? AND expires_at <= ?
		  ORDER BY expires_at ASC, id ASC LIMIT ?`,
		GrantStatusActive, nowUnix, windowEndUnix, limit,
	)
}

// MarkExpiringGrantPreNotified records that the pre-expiry reminder was sent.
func (d *SQLDirectory) MarkExpiringGrantPreNotified(id, whenUnix int64) error {
	_, err := d.db.Exec(
		`UPDATE expiring_grants SET pre_notified_at = ?, last_error = '', updated_at = ? WHERE id = ?`,
		whenUnix, whenUnix, id,
	)
	return err
}

// MarkExpiringGrantExpired marks a grant expired after its permission is removed.
func (d *SQLDirectory) MarkExpiringGrantExpired(id, whenUnix int64, notified bool) error {
	notifAt := int64(0)
	if notified {
		notifAt = whenUnix
	}
	_, err := d.db.Exec(
		`UPDATE expiring_grants SET status = ?, expired_notified_at = ?, last_error = '', updated_at = ? WHERE id = ?`,
		GrantStatusExpired, notifAt, whenUnix, id,
	)
	return err
}

// MarkExpiringGrantError records a transient sweeper error for retry on the next tick.
func (d *SQLDirectory) MarkExpiringGrantError(id, whenUnix int64, msg string) error {
	_, err := d.db.Exec(
		`UPDATE expiring_grants SET last_error = ?, updated_at = ? WHERE id = ?`,
		truncateRunes(strings.TrimSpace(msg), 512), whenUnix, id,
	)
	return err
}

// RevokeExpiringGrant marks one active grant as revoked.
func (d *SQLDirectory) RevokeExpiringGrant(id int64, actor string, whenUnix int64) (bool, error) {
	res, err := d.db.Exec(
		`UPDATE expiring_grants SET status = ?, revoked_at = ?, revoked_by = ?, last_error = '', updated_at = ?
		  WHERE id = ? AND status = ?`,
		GrantStatusRevoked, whenUnix, truncateGrantASCII(strings.ToLower(strings.TrimSpace(actor)), 320), whenUnix, id, GrantStatusActive,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// RevokeExpiringGrantsByMatch revokes active grants for an owner and grant type
// matching target (or every active grant of that type when target is empty).
func (d *SQLDirectory) RevokeExpiringGrantsByMatch(owner, grantType, target, actor string, whenUnix int64) (int64, error) {
	owner = strings.ToLower(strings.TrimSpace(owner))
	grantType = strings.ToLower(strings.TrimSpace(grantType))
	target = strings.ToLower(strings.TrimSpace(target))
	actor = truncateGrantASCII(strings.ToLower(strings.TrimSpace(actor)), 320)
	if target == "" {
		res, err := d.db.Exec(
			`UPDATE expiring_grants SET status = ?, revoked_at = ?, revoked_by = ?, updated_at = ?
			  WHERE owner_username = ? AND grant_type = ? AND status = ?`,
			GrantStatusRevoked, whenUnix, actor, whenUnix, owner, grantType, GrantStatusActive,
		)
		if err != nil {
			return 0, err
		}
		return res.RowsAffected()
	}
	res, err := d.db.Exec(
		`UPDATE expiring_grants SET status = ?, revoked_at = ?, revoked_by = ?, updated_at = ?
		  WHERE owner_username = ? AND grant_type = ? AND target = ? AND status = ?`,
		GrantStatusRevoked, whenUnix, actor, whenUnix, owner, grantType, target, GrantStatusActive,
	)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ExtendExpiringGrant pushes an active grant's expiry forward, clears pre-expiry
// reminder state so the new window fires again, and syncs forwards.expires_at.
func (d *SQLDirectory) ExtendExpiringGrant(id, newExpiresAt, nowUnix int64) (ExpiringGrant, bool, error) {
	g, ok, err := d.GetExpiringGrant(id)
	if err != nil || !ok {
		return ExpiringGrant{}, false, err
	}
	if g.Status != GrantStatusActive {
		return ExpiringGrant{}, false, errors.New("directory: only active grants can be extended")
	}
	if newExpiresAt <= nowUnix || newExpiresAt <= g.ExpiresAt {
		return ExpiringGrant{}, false, errors.New("directory: new expiry must be later than now and current expiry")
	}
	if err := d.extendExpiringGrantTx(g, newExpiresAt, nowUnix); err != nil {
		return ExpiringGrant{}, false, err
	}
	g.ExpiresAt = newExpiresAt
	g.PreNotifiedAt = 0
	g.LastError = ""
	g.UpdatedAt = nowUnix
	return g, true, nil
}

func (d *SQLDirectory) extendExpiringGrantTx(g ExpiringGrant, newExpiresAt, nowUnix int64) (err error) {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	if _, err := tx.Exec(
		`UPDATE expiring_grants SET expires_at = ?, pre_notified_at = 0, last_error = '', updated_at = ?
		  WHERE id = ? AND status = ?`,
		newExpiresAt, nowUnix, g.ID, GrantStatusActive,
	); err != nil {
		return err
	}
	if g.GrantType == GrantTypeForward {
		if _, err := tx.Exec(
			`UPDATE forwards SET expires_at = ?, updated_at = ? WHERE username = ? AND LOWER(destination) = ?`,
			newExpiresAt, nowUnix, g.OwnerUsername, g.Target,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// IsGrantExpired implements GrantExpiryChecker: it reports true when an active
// expiring_grants row for (owner, grantType, target) has reached expires_at.
func (d *SQLDirectory) IsGrantExpired(owner, grantType, target string, nowUnix int64) (bool, error) {
	owner = strings.ToLower(strings.TrimSpace(owner))
	grantType = strings.ToLower(strings.TrimSpace(grantType))
	target = strings.ToLower(strings.TrimSpace(target))
	var cnt int
	err := d.db.QueryRow(
		`SELECT COUNT(*) FROM expiring_grants
		  WHERE owner_username = ? AND grant_type = ? AND target = ? AND status = ? AND expires_at <= ?`,
		owner, grantType, target, GrantStatusActive, nowUnix,
	).Scan(&cnt)
	if err != nil {
		return false, err
	}
	return cnt > 0, nil
}

// ReconcileRevokedGrants marks active expiring_grants of grantType for owner as
// revoked when their target is no longer present in keepTargets.
func (d *SQLDirectory) ReconcileRevokedGrants(owner, grantType string, keepTargets []string, actor string, nowUnix int64) error {
	grants, err := d.ListExpiringGrants(ExpiringGrantFilter{
		OwnerUsername: owner, GrantType: grantType, Status: GrantStatusActive, Limit: 200,
	})
	if err != nil {
		return err
	}
	keep := make(map[string]bool, len(keepTargets))
	for _, t := range keepTargets {
		keep[strings.ToLower(strings.TrimSpace(t))] = true
	}
	for i := range grants {
		if keep[strings.ToLower(grants[i].Target)] {
			continue
		}
		if _, rErr := d.RevokeExpiringGrant(grants[i].ID, actor, nowUnix); rErr != nil {
			return rErr
		}
	}
	return nil
}

func truncateRunes(s string, maxLen int) string {
	r := []rune(s)
	if len(r) <= maxLen {
		return s
	}
	return string(r[:maxLen])
}

func truncateGrantASCII(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}
