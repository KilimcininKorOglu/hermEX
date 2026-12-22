package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// JIT privileged access defaults, bounds, and grant statuses.
const (
	MinJITDurationMin = 5
	MaxJITDurationMin = 1440
	DefJITDurationMin = 60
	DefJITMaxDurMin   = 240
	MinJITReasonLen   = 1
	MaxJITReasonLen   = 200
	DefJITReasonLen   = 10

	JITStatusPending = "pending"
	JITStatusActive  = "active"
	JITStatusExpired = "expired"
	JITStatusRevoked = "revoked"
	JITStatusDenied  = "denied"
)

// DefaultJITAllowedPermissions lists the privileged roles eligible for JIT by default.
var DefaultJITAllowedPermissions = []string{
	PermComplianceAdmin,
	PermDiscoveryManagement,
	PermSystemAdmin,
}

var (
	// ErrInvalidJITSettings reports out-of-range or invalid JIT policy settings.
	ErrInvalidJITSettings = errors.New("directory: invalid jit access settings")
	// ErrJITDisabled reports that JIT privileged access is globally disabled.
	ErrJITDisabled = errors.New("directory: jit access is disabled")
	// ErrJITPermissionDisallowed reports a permission forbidden by JIT policy.
	ErrJITPermissionDisallowed = errors.New("directory: permission not allowed for jit access")
	// ErrJITReasonTooShort reports a missing or overly short justification note.
	ErrJITReasonTooShort = errors.New("directory: jit justification reason is too short")
	// ErrJITDurationInvalid reports a requested duration outside policy bounds.
	ErrJITDurationInvalid = errors.New("directory: jit duration outside policy bounds")
	// ErrJITNotEligible reports that the user has no matching standing eligibility.
	ErrJITNotEligible = errors.New("directory: user is not eligible for requested jit permission")
	// ErrJITSelfApprovalForbidden reports an attempt to approve one's own JIT request.
	ErrJITSelfApprovalForbidden = errors.New("directory: self-approval of jit requests is forbidden")
	// ErrJITInvalidTransition reports a state transition invalid for the grant status.
	ErrJITInvalidTransition = errors.New("directory: invalid jit grant status transition")
)

// JITAccessSettings stores global policy guardrails for Just-In-Time elevation.
type JITAccessSettings struct {
	Enabled            bool     `json:"enabled"`
	DefaultDurationMin int      `json:"default_duration_min"`
	MaxDurationMin     int      `json:"max_duration_min"`
	MinReasonLen       int      `json:"min_reason_len"`
	RequireApproval    bool     `json:"require_approval"`
	NotifyEnabled      bool     `json:"notify_enabled"`
	AllowedPermissions []string `json:"allowed_permissions"`
	UpdatedAt          int64    `json:"updated_at"`
}

// JITEligibility grants a user standing eligibility to activate or request a temporary role.
type JITEligibility struct {
	ID              int64  `json:"id"`
	UserID          int64  `json:"user_id"`
	Username        string `json:"username"`
	Permission      string `json:"permission"`
	Params          string `json:"params"`
	MaxDurationMin  int    `json:"max_duration_min"`
	RequireApproval bool   `json:"require_approval"`
	Note            string `json:"note"`
	CreatedBy       string `json:"created_by"`
	CreatedAt       int64  `json:"created_at"`
}

// JITGrant records one JIT request, active elevation, or historical outcome.
type JITGrant struct {
	ID                int64  `json:"id"`
	UserID            int64  `json:"user_id"`
	Username          string `json:"username"`
	EligibilityID     int64  `json:"eligibility_id"`
	Permission        string `json:"permission"`
	Params            string `json:"params"`
	Reason            string `json:"reason"`
	Status            string `json:"status"`
	RequestedBy       string `json:"requested_by"`
	ApprovedBy        string `json:"approved_by"`
	ApprovedAt        int64  `json:"approved_at"`
	RevokedBy         string `json:"revoked_by"`
	RevokedAt         int64  `json:"revoked_at"`
	DecisionNote      string `json:"decision_note"`
	StartsAt          int64  `json:"starts_at"`
	ExpiresAt         int64  `json:"expires_at"`
	ExpiredNotifiedAt int64  `json:"expired_notified_at"`
	CreatedAt         int64  `json:"created_at"`
	UpdatedAt         int64  `json:"updated_at"`
}

// JITGrantFilter narrows ListJITGrants results.
type JITGrantFilter struct {
	Status     string
	UserID     int64
	Permission string
	Limit      int
}

// DefaultJITAccessSettings returns the default policy guardrails.
func DefaultJITAccessSettings() JITAccessSettings {
	return JITAccessSettings{
		Enabled:            true,
		DefaultDurationMin: DefJITDurationMin,
		MaxDurationMin:     DefJITMaxDurMin,
		MinReasonLen:       DefJITReasonLen,
		RequireApproval:    false,
		NotifyEnabled:      true,
		AllowedPermissions: append([]string(nil), DefaultJITAllowedPermissions...),
	}
}

// NormalizeAndValidateJITSettings fills zero defaults and validates bounds and permission names.
func NormalizeAndValidateJITSettings(s JITAccessSettings) (JITAccessSettings, error) {
	s = applyJITSettingDefaults(s)
	if err := validateJITSettingBounds(s); err != nil {
		return JITAccessSettings{}, err
	}
	perms, err := normalizeJITAllowedPermissions(s.AllowedPermissions)
	if err != nil {
		return JITAccessSettings{}, err
	}
	s.AllowedPermissions = perms
	return s, nil
}

func applyJITSettingDefaults(s JITAccessSettings) JITAccessSettings {
	if s.DefaultDurationMin == 0 {
		s.DefaultDurationMin = DefJITDurationMin
	}
	if s.MaxDurationMin == 0 {
		s.MaxDurationMin = DefJITMaxDurMin
	}
	if s.MinReasonLen == 0 {
		s.MinReasonLen = DefJITReasonLen
	}
	return s
}

func validateJITSettingBounds(s JITAccessSettings) error {
	if s.MaxDurationMin < MinJITDurationMin || s.MaxDurationMin > MaxJITDurationMin {
		return ErrInvalidJITSettings
	}
	if s.DefaultDurationMin < MinJITDurationMin || s.DefaultDurationMin > s.MaxDurationMin {
		return ErrInvalidJITSettings
	}
	if s.MinReasonLen < MinJITReasonLen || s.MinReasonLen > MaxJITReasonLen {
		return ErrInvalidJITSettings
	}
	return nil
}

func normalizeJITAllowedPermissions(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return append([]string(nil), DefaultJITAllowedPermissions...), nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		name := strings.TrimSpace(entry)
		if name == "" {
			continue
		}
		_, known := permScoped(name)
		if !known {
			return nil, fmt.Errorf("%w: unknown permission %q", ErrInvalidJITSettings, name)
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	if len(out) == 0 {
		return nil, ErrInvalidJITSettings
	}
	slices.Sort(out)
	return out, nil
}

func splitCSVPermissions(csv string) []string {
	parts := strings.Split(csv, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return append([]string(nil), DefaultJITAllowedPermissions...)
	}
	return out
}

func (d *SQLDirectory) activeJITPermissions(userID, nowUnix int64) ([]Permission, error) {
	return queryRows(d.db,
		`SELECT permission, params
		   FROM jit_grants
		  WHERE user_id = ? AND status = ? AND starts_at <= ? AND expires_at > ?`,
		[]any{userID, JITStatusActive, nowUnix, nowUnix}, scanPermission)
}

// ActiveJITGrantIDsForUser returns IDs of currently active JIT grants held by userID.
func (d *SQLDirectory) ActiveJITGrantIDsForUser(userID, nowUnix int64) ([]int64, error) {
	if userID <= 0 {
		return nil, nil
	}
	return queryRows(d.db,
		`SELECT id FROM jit_grants
		  WHERE user_id = ? AND status = ? AND starts_at <= ? AND expires_at > ?
		  ORDER BY id ASC`,
		[]any{userID, JITStatusActive, nowUnix, nowUnix}, scanOne[int64])
}

// GetJITAccessSettings reads the global JIT policy singleton.
func (d *SQLDirectory) GetJITAccessSettings() (JITAccessSettings, bool, error) {
	var s JITAccessSettings
	var enabled, reqApp, notify int
	var allowedCSV string
	err := d.db.QueryRow(
		`SELECT enabled, default_duration_min, max_duration_min, min_reason_len,
		        require_approval, notify_enabled, allowed_permissions, updated_at
		   FROM jit_access_settings WHERE id = 1`,
	).Scan(&enabled, &s.DefaultDurationMin, &s.MaxDurationMin, &s.MinReasonLen,
		&reqApp, &notify, &allowedCSV, &s.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultJITAccessSettings(), false, nil
	}
	if err != nil {
		return JITAccessSettings{}, false, err
	}
	s.Enabled = enabled != 0
	s.RequireApproval = reqApp != 0
	s.NotifyEnabled = notify != 0
	s.AllowedPermissions = splitCSVPermissions(allowedCSV)
	return s, true, nil
}

// SetJITAccessSettings validates and persists the global JIT policy singleton.
func (d *SQLDirectory) SetJITAccessSettings(s JITAccessSettings) error {
	norm, err := NormalizeAndValidateJITSettings(s)
	if err != nil {
		return err
	}
	_, err = d.db.Exec(
		`INSERT INTO jit_access_settings (
			id, enabled, default_duration_min, max_duration_min,
			min_reason_len, require_approval, notify_enabled, allowed_permissions, updated_at
		) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			enabled = VALUES(enabled),
			default_duration_min = VALUES(default_duration_min),
			max_duration_min = VALUES(max_duration_min),
			min_reason_len = VALUES(min_reason_len),
			require_approval = VALUES(require_approval),
			notify_enabled = VALUES(notify_enabled),
			allowed_permissions = VALUES(allowed_permissions),
			updated_at = VALUES(updated_at)`,
		boolToInt(norm.Enabled), norm.DefaultDurationMin, norm.MaxDurationMin,
		norm.MinReasonLen, boolToInt(norm.RequireApproval), boolToInt(norm.NotifyEnabled),
		strings.Join(norm.AllowedPermissions, ","), time.Now().Unix(),
	)
	return err
}

func jitPolicyAllows(cfg JITAccessSettings, perm Permission) error {
	if !cfg.Enabled {
		return ErrJITDisabled
	}
	if err := validatePermission(perm); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidJITSettings, err)
	}
	if !slices.Contains(cfg.AllowedPermissions, perm.Name) {
		return fmt.Errorf("%w: %s", ErrJITPermissionDisallowed, perm.Name)
	}
	return nil
}

func validateJITReason(reason string, minLen int) (string, error) {
	trimmed := strings.TrimSpace(reason)
	if len([]rune(trimmed)) < minLen {
		return "", fmt.Errorf("%w: minimum %d characters", ErrJITReasonTooShort, minLen)
	}
	return capString(trimmed, 1024), nil
}

func resolveJITDuration(reqMin, maxCap, defMin int) (int, error) {
	if reqMin == 0 {
		reqMin = min(defMin, maxCap)
	}
	if reqMin < MinJITDurationMin || reqMin > maxCap {
		return 0, fmt.Errorf("%w: must be %d..%d minutes", ErrJITDurationInvalid, MinJITDurationMin, maxCap)
	}
	return reqMin, nil
}

// CreateJITEligibility creates or updates standing eligibility for userID.
func (d *SQLDirectory) CreateJITEligibility(in JITEligibility) (JITEligibility, error) {
	cfg, _, err := d.GetJITAccessSettings()
	if err != nil {
		return JITEligibility{}, err
	}
	perm := Permission{Name: strings.TrimSpace(in.Permission), Params: strings.TrimSpace(in.Params)}
	if err := validatePermission(perm); err != nil {
		return JITEligibility{}, fmt.Errorf("%w: %v", ErrInvalidJITSettings, err)
	}
	if !slices.Contains(cfg.AllowedPermissions, perm.Name) {
		return JITEligibility{}, fmt.Errorf("%w: %s", ErrJITPermissionDisallowed, perm.Name)
	}
	dur, err := resolveJITDuration(in.MaxDurationMin, cfg.MaxDurationMin, cfg.MaxDurationMin)
	if err != nil {
		return JITEligibility{}, err
	}
	now := time.Now().Unix()
	note := capString(strings.TrimSpace(in.Note), 512)
	actor := capString(strings.TrimSpace(in.CreatedBy), 320)
	res, err := d.db.Exec(
		`INSERT INTO jit_eligibilities (user_id, permission, params, max_duration_min, require_approval, note, created_by, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
			max_duration_min = VALUES(max_duration_min),
			require_approval = VALUES(require_approval),
			note = VALUES(note),
			created_by = VALUES(created_by)`,
		in.UserID, perm.Name, perm.Params, dur, boolToInt(in.RequireApproval), note, actor, now,
	)
	if err != nil {
		return JITEligibility{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return JITEligibility{}, err
	}
	return d.lookupJITEligibility(id, in.UserID, perm)
}

func (d *SQLDirectory) lookupJITEligibility(id, userID int64, perm Permission) (JITEligibility, error) {
	var row JITEligibility
	var reqApp int
	var err error
	if id > 0 {
		err = d.db.QueryRow(
			`SELECT e.id, e.user_id, u.username, e.permission, e.params, e.max_duration_min, e.require_approval, e.note, e.created_by, e.created_at
			   FROM jit_eligibilities e JOIN users u ON u.id = e.user_id WHERE e.id = ?`, id,
		).Scan(&row.ID, &row.UserID, &row.Username, &row.Permission, &row.Params, &row.MaxDurationMin, &reqApp, &row.Note, &row.CreatedBy, &row.CreatedAt)
	} else {
		err = d.db.QueryRow(
			`SELECT e.id, e.user_id, u.username, e.permission, e.params, e.max_duration_min, e.require_approval, e.note, e.created_by, e.created_at
			   FROM jit_eligibilities e JOIN users u ON u.id = e.user_id WHERE e.user_id = ? AND e.permission = ? AND e.params = ?`,
			userID, perm.Name, perm.Params,
		).Scan(&row.ID, &row.UserID, &row.Username, &row.Permission, &row.Params, &row.MaxDurationMin, &reqApp, &row.Note, &row.CreatedBy, &row.CreatedAt)
	}
	row.RequireApproval = reqApp != 0
	return row, err
}

// ListJITEligibilities lists standing JIT eligibilities for one user or all users when userID == 0.
func (d *SQLDirectory) ListJITEligibilities(userID int64) (out []JITEligibility, err error) {
	query := `SELECT e.id, e.user_id, u.username, e.permission, e.params, e.max_duration_min, e.require_approval, e.note, e.created_by, e.created_at
		FROM jit_eligibilities e JOIN users u ON u.id = e.user_id`
	var args []any
	if userID > 0 {
		query += ` WHERE e.user_id = ?`
		args = append(args, userID)
	}
	query += ` ORDER BY e.id DESC`
	rows, err := d.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = []JITEligibility{}
	for rows.Next() {
		var row JITEligibility
		var reqApp int
		if sErr := rows.Scan(&row.ID, &row.UserID, &row.Username, &row.Permission, &row.Params,
			&row.MaxDurationMin, &reqApp, &row.Note, &row.CreatedBy, &row.CreatedAt); sErr != nil {
			return nil, sErr
		}
		row.RequireApproval = reqApp != 0
		out = append(out, row)
	}
	return out, rows.Err()
}

// DeleteJITEligibility removes one standing eligibility record by ID.
func (d *SQLDirectory) DeleteJITEligibility(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM jit_eligibilities WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// HasJITEligibility reports whether userID holds at least one standing JIT eligibility.
func (d *SQLDirectory) HasJITEligibility(userID int64) (bool, error) {
	var one int
	err := d.db.QueryRow(`SELECT 1 FROM jit_eligibilities WHERE user_id = ? LIMIT 1`, userID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// CreateDirectJITGrant immediately activates a time-bounded JIT grant issued by a SystemAdmin.
func (d *SQLDirectory) CreateDirectJITGrant(userID int64, perm Permission, durationMin int, reason, actor string) (JITGrant, error) {
	cfg, _, err := d.GetJITAccessSettings()
	if err != nil {
		return JITGrant{}, err
	}
	perm = Permission{Name: strings.TrimSpace(perm.Name), Params: strings.TrimSpace(perm.Params)}
	if err := jitPolicyAllows(cfg, perm); err != nil {
		return JITGrant{}, err
	}
	dur, err := resolveJITDuration(durationMin, cfg.MaxDurationMin, cfg.DefaultDurationMin)
	if err != nil {
		return JITGrant{}, err
	}
	cleanReason, err := validateJITReason(reason, cfg.MinReasonLen)
	if err != nil {
		return JITGrant{}, err
	}
	now := time.Now().Unix()
	actor = capString(strings.TrimSpace(actor), 320)
	expires := now + int64(dur)*60
	res, err := d.db.Exec(
		`INSERT INTO jit_grants (
			user_id, eligibility_id, permission, params, reason, status,
			requested_by, approved_by, approved_at, starts_at, expires_at, created_at, updated_at
		) VALUES (?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		userID, perm.Name, perm.Params, cleanReason, JITStatusActive,
		actor, actor, now, now, expires, now, now,
	)
	if err != nil {
		return JITGrant{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return JITGrant{}, err
	}
	g, _, err := d.GetJITGrant(id)
	return g, err
}

// RequestJITGrant activates or queues a pending JIT grant for an eligible user.
func (d *SQLDirectory) RequestJITGrant(userID int64, perm Permission, durationMin int, reason, actor string) (JITGrant, error) {
	cfg, _, err := d.GetJITAccessSettings()
	if err != nil {
		return JITGrant{}, err
	}
	perm = Permission{Name: strings.TrimSpace(perm.Name), Params: strings.TrimSpace(perm.Params)}
	if err := jitPolicyAllows(cfg, perm); err != nil {
		return JITGrant{}, err
	}
	elig, err := d.lookupJITEligibility(0, userID, perm)
	if errors.Is(err, sql.ErrNoRows) {
		return JITGrant{}, ErrJITNotEligible
	}
	if err != nil {
		return JITGrant{}, err
	}
	maxCap := min(cfg.MaxDurationMin, elig.MaxDurationMin)
	dur, err := resolveJITDuration(durationMin, maxCap, min(cfg.DefaultDurationMin, maxCap))
	if err != nil {
		return JITGrant{}, err
	}
	cleanReason, err := validateJITReason(reason, cfg.MinReasonLen)
	if err != nil {
		return JITGrant{}, err
	}
	return d.insertRequestedJITGrant(userID, elig, perm, dur, cleanReason, actor, cfg.RequireApproval || elig.RequireApproval)
}

func (d *SQLDirectory) insertRequestedJITGrant(userID int64, elig JITEligibility, perm Permission, durMin int, reason, actor string, needsApproval bool) (JITGrant, error) {
	now := time.Now().Unix()
	actor = capString(strings.TrimSpace(actor), 320)
	status := JITStatusActive
	approvedBy := actor
	approvedAt := now
	startsAt := now
	expiresAt := now + int64(durMin)*60
	if needsApproval {
		status = JITStatusPending
		approvedBy = ""
		approvedAt = 0
		startsAt = 0
		expiresAt = int64(durMin) * 60
	}
	res, err := d.db.Exec(
		`INSERT INTO jit_grants (
			user_id, eligibility_id, permission, params, reason, status,
			requested_by, approved_by, approved_at, starts_at, expires_at, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		userID, elig.ID, perm.Name, perm.Params, reason, status,
		actor, approvedBy, approvedAt, startsAt, expiresAt, now, now,
	)
	if err != nil {
		return JITGrant{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return JITGrant{}, err
	}
	g, _, err := d.GetJITGrant(id)
	return g, err
}

// ApproveJITGrant activates a pending JIT request, refusing self-approval.
func (d *SQLDirectory) ApproveJITGrant(id int64, approver string, approverUserID int64, note string) (JITGrant, error) {
	g, found, err := d.GetJITGrant(id)
	if err != nil {
		return JITGrant{}, err
	}
	if !found {
		return JITGrant{}, sql.ErrNoRows
	}
	if err := d.canApproveJITGrant(g, approver, approverUserID); err != nil {
		return JITGrant{}, err
	}
	now := time.Now().Unix()
	durSec := g.ExpiresAt
	if durSec <= 0 {
		durSec = DefJITDurationMin * 60
	}
	res, err := d.db.Exec(
		`UPDATE jit_grants
		    SET status = ?, approved_by = ?, approved_at = ?, decision_note = ?,
		        starts_at = ?, expires_at = ?, updated_at = ?
		  WHERE id = ? AND status = ?`,
		JITStatusActive, capString(strings.TrimSpace(approver), 320), now,
		capString(strings.TrimSpace(note), 512), now, now+durSec, now, id, JITStatusPending,
	)
	if err != nil {
		return JITGrant{}, err
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 {
		return JITGrant{}, ErrJITInvalidTransition
	}
	updated, _, err := d.GetJITGrant(id)
	return updated, err
}

func (d *SQLDirectory) canApproveJITGrant(g JITGrant, approver string, approverUserID int64) error {
	if g.Status != JITStatusPending {
		return ErrJITInvalidTransition
	}
	if isJITSelfApprover(g, approver, approverUserID) {
		return ErrJITSelfApprovalForbidden
	}
	cfg, _, err := d.GetJITAccessSettings()
	if err != nil {
		return err
	}
	return jitPolicyAllows(cfg, Permission{Name: g.Permission, Params: g.Params})
}

func isJITSelfApprover(g JITGrant, approver string, approverUserID int64) bool {
	if approverUserID > 0 && approverUserID == g.UserID {
		return true
	}
	clean := strings.TrimSpace(approver)
	if strings.EqualFold(clean, g.Username) {
		return true
	}
	return g.RequestedBy != "" && strings.EqualFold(clean, g.RequestedBy)
}

// DenyJITGrant marks a pending JIT request denied.
func (d *SQLDirectory) DenyJITGrant(id int64, actor, note string) (JITGrant, error) {
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`UPDATE jit_grants SET status = ?, revoked_by = ?, revoked_at = ?, decision_note = ?, updated_at = ?
		  WHERE id = ? AND status = ?`,
		JITStatusDenied, capString(strings.TrimSpace(actor), 320), now,
		capString(strings.TrimSpace(note), 512), now, id, JITStatusPending,
	)
	if err != nil {
		return JITGrant{}, err
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 {
		return JITGrant{}, ErrJITInvalidTransition
	}
	updated, _, err := d.GetJITGrant(id)
	return updated, err
}

// RevokeJITGrant revokes an active or pending JIT grant immediately.
func (d *SQLDirectory) RevokeJITGrant(id int64, actor, note string) (JITGrant, error) {
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`UPDATE jit_grants SET status = ?, revoked_by = ?, revoked_at = ?, decision_note = ?, updated_at = ?
		  WHERE id = ? AND status IN (?, ?)`,
		JITStatusRevoked, capString(strings.TrimSpace(actor), 320), now,
		capString(strings.TrimSpace(note), 512), now, id, JITStatusActive, JITStatusPending,
	)
	if err != nil {
		return JITGrant{}, err
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 {
		return JITGrant{}, ErrJITInvalidTransition
	}
	updated, _, err := d.GetJITGrant(id)
	return updated, err
}

// ExpireDueJITGrants transitions active grants whose expires_at <= nowUnix to expired
// and returns the transitioned rows for audit and notification.
func (d *SQLDirectory) ExpireDueJITGrants(nowUnix int64, limit int) (expired []JITGrant, err error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := d.db.Query(
		`SELECT `+jitGrantSelectCols+`
		   FROM jit_grants g JOIN users u ON u.id = g.user_id
		  WHERE g.status = ? AND g.expires_at <= ?
		  ORDER BY g.expires_at ASC, g.id ASC LIMIT ?`,
		JITStatusActive, nowUnix, limit,
	)
	if err != nil {
		return nil, err
	}
	due, err := scanJITGrants(rows)
	if err != nil {
		return nil, err
	}
	expired = make([]JITGrant, 0, len(due))
	for _, g := range due {
		res, uErr := d.db.Exec(
			`UPDATE jit_grants SET status = ?, updated_at = ? WHERE id = ? AND status = ?`,
			JITStatusExpired, nowUnix, g.ID, JITStatusActive,
		)
		if uErr != nil {
			return expired, uErr
		}
		if n, rErr := res.RowsAffected(); rErr == nil && n > 0 {
			g.Status = JITStatusExpired
			g.UpdatedAt = nowUnix
			expired = append(expired, g)
		}
	}
	return expired, nil
}

// MarkJITGrantExpiredNotified marks an expired grant notification sent.
func (d *SQLDirectory) MarkJITGrantExpiredNotified(id, whenUnix int64) error {
	_, err := d.db.Exec(`UPDATE jit_grants SET expired_notified_at = ? WHERE id = ?`, whenUnix, id)
	return err
}

const jitGrantSelectCols = `g.id, g.user_id, u.username, COALESCE(g.eligibility_id, 0), g.permission, g.params,
	g.reason, g.status, g.requested_by, g.approved_by, g.approved_at,
	g.revoked_by, g.revoked_at, g.decision_note, g.starts_at, g.expires_at,
	g.expired_notified_at, g.created_at, g.updated_at`

func scanJITGrant(sc interface{ Scan(...any) error }) (JITGrant, error) {
	var g JITGrant
	err := sc.Scan(
		&g.ID, &g.UserID, &g.Username, &g.EligibilityID, &g.Permission, &g.Params,
		&g.Reason, &g.Status, &g.RequestedBy, &g.ApprovedBy, &g.ApprovedAt,
		&g.RevokedBy, &g.RevokedAt, &g.DecisionNote, &g.StartsAt, &g.ExpiresAt,
		&g.ExpiredNotifiedAt, &g.CreatedAt, &g.UpdatedAt,
	)
	return g, err
}

func scanJITGrants(rows *sql.Rows) (out []JITGrant, err error) {
	defer closeRows(rows, &err)
	out = []JITGrant{}
	for rows.Next() {
		g, sErr := scanJITGrant(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// GetJITGrant fetches a single JIT grant record by ID.
func (d *SQLDirectory) GetJITGrant(id int64) (JITGrant, bool, error) {
	row := d.db.QueryRow(
		`SELECT `+jitGrantSelectCols+` FROM jit_grants g JOIN users u ON u.id = g.user_id WHERE g.id = ?`, id,
	)
	g, err := scanJITGrant(row)
	if errors.Is(err, sql.ErrNoRows) {
		return JITGrant{}, false, nil
	}
	if err != nil {
		return JITGrant{}, false, err
	}
	return g, true, nil
}

// ListJITGrants lists JIT grant records matching optional filter constraints.
func (d *SQLDirectory) ListJITGrants(f JITGrantFilter) ([]JITGrant, error) {
	var conds []string
	var args []any
	if st := strings.TrimSpace(f.Status); st != "" {
		conds = append(conds, `g.status = ?`)
		args = append(args, st)
	}
	if f.UserID > 0 {
		conds = append(conds, `g.user_id = ?`)
		args = append(args, f.UserID)
	}
	if perm := strings.TrimSpace(f.Permission); perm != "" {
		conds = append(conds, `g.permission = ?`)
		args = append(args, perm)
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	args = append(args, limit)
	rows, err := d.db.Query(
		`SELECT `+jitGrantSelectCols+` FROM jit_grants g JOIN users u ON u.id = g.user_id`+where+` ORDER BY g.id DESC LIMIT ?`,
		args...,
	)
	if err != nil {
		return nil, err
	}
	return scanJITGrants(rows)
}
