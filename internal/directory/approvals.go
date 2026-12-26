package directory

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Four-eyes approval actions, statuses, and setting bounds.
const (
	ApprovalActionEDiscoveryExport     = "ediscovery_export"
	ApprovalActionEDiscoveryItemExport = "ediscovery_item_export"
	ApprovalActionSystemAdminGrant     = "system_admin_grant"
	ApprovalActionDomainDelete         = "domain_delete"
	ApprovalActionArchivePurge         = "archive_purge"
	ApprovalActionLitigationHoldRemove = "litigation_hold_remove"

	ApprovalStatusPending   = "pending"
	ApprovalStatusExecuting = "executing"
	ApprovalStatusExecuted  = "executed"
	ApprovalStatusFailed    = "failed"
	ApprovalStatusDenied    = "denied"
	ApprovalStatusCancelled = "cancelled"
	ApprovalStatusExpired   = "expired"

	MinApprovalTTLHours  = 1
	MaxApprovalTTLHours  = 720
	DefApprovalTTLHours  = 24
	MinApprovalReasonLen = 0
	MaxApprovalReasonLen = 200
	DefApprovalReasonLen = 0
	maxApprovalNoteLen   = 512
	maxApprovalErrLen    = 1024
)

// DefaultApprovalActions lists the five configurable policy keys gated by dual control.
var DefaultApprovalActions = []string{
	ApprovalActionArchivePurge,
	ApprovalActionDomainDelete,
	ApprovalActionEDiscoveryExport,
	ApprovalActionLitigationHoldRemove,
	ApprovalActionSystemAdminGrant,
}

var (
	// ErrInvalidApprovalSettings reports invalid TTL, reason length, or action keys.
	ErrInvalidApprovalSettings = errors.New("directory: invalid approval settings")
	// ErrInvalidApprovalRequest reports a malformed approval request.
	ErrInvalidApprovalRequest = errors.New("directory: invalid approval request")
	// ErrApprovalNotFound reports that no approval request exists with the requested ID.
	ErrApprovalNotFound = errors.New("directory: approval request not found")
	// ErrApprovalSelfDecisionForbidden reports a requester trying to approve or deny their own request.
	ErrApprovalSelfDecisionForbidden = errors.New("directory: requester cannot approve or deny own request")
	// ErrApprovalInvalidTransition reports an invalid status transition for an approval request.
	ErrApprovalInvalidTransition = errors.New("directory: invalid approval status transition")
	// ErrApprovalExpired reports that an approval request has passed its expiration time.
	ErrApprovalExpired = errors.New("directory: approval request expired")
	// ErrApprovalReasonTooShort reports a justification shorter than min_reason_len.
	ErrApprovalReasonTooShort = errors.New("directory: approval reason is too short")
)

// ApprovalSettings stores global four-eyes dual-control settings.
type ApprovalSettings struct {
	Enabled         bool     `json:"enabled"`
	TTLHours        int      `json:"ttl_hours"`
	MinReasonLen    int      `json:"min_reason_len"`
	RequiredActions []string `json:"required_actions"`
	UpdatedAt       int64    `json:"updated_at"`
}

// ApprovalRequest records one critical administrator operation awaiting or past dual-control review.
type ApprovalRequest struct {
	ID                int64  `json:"id"`
	Action            string `json:"action"`
	SettingKey        string `json:"setting_key"`
	TargetType        string `json:"target_type"`
	TargetLabel       string `json:"target_label"`
	ScopeDomainID     int64  `json:"scope_domain_id"`
	ScopeOrgID        int64  `json:"scope_org_id"`
	PayloadJSON       string `json:"payload_json"`
	Reason            string `json:"reason"`
	Status            string `json:"status"`
	RequestedByUserID int64  `json:"requested_by_user_id"`
	RequestedByLogin  string `json:"requested_by_login"`
	DecidedByUserID   int64  `json:"decided_by_user_id,omitempty"`
	DecidedByLogin    string `json:"decided_by_login,omitempty"`
	DecisionNote      string `json:"decision_note,omitempty"`
	ResultJSON        string `json:"result_json,omitempty"`
	ErrorText         string `json:"error_text,omitempty"`
	CreatedAt         int64  `json:"created_at"`
	UpdatedAt         int64  `json:"updated_at"`
	ExpiresAt         int64  `json:"expires_at"`
	DecidedAt         int64  `json:"decided_at,omitempty"`
	ExecutedAt        int64  `json:"executed_at,omitempty"`
}

// ApprovalFilter narrows ListApprovalRequests results.
type ApprovalFilter struct {
	Status string
	Action string
	Limit  int
}

// DefaultApprovalSettings returns the safe bootstrap defaults (disabled until enabled by an admin).
func DefaultApprovalSettings() ApprovalSettings {
	return ApprovalSettings{
		Enabled:         false,
		TTLHours:        DefApprovalTTLHours,
		MinReasonLen:    DefApprovalReasonLen,
		RequiredActions: append([]string(nil), DefaultApprovalActions...),
	}
}

// ApprovalSettingKey maps an execution action to its configurable toggle key.
func ApprovalSettingKey(action string) string {
	norm := strings.ToLower(strings.TrimSpace(action))
	if norm == ApprovalActionEDiscoveryItemExport {
		return ApprovalActionEDiscoveryExport
	}
	return norm
}

// ValidApprovalAction reports whether action is one of the supported approval actions.
func ValidApprovalAction(action string) bool {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case ApprovalActionEDiscoveryExport,
		ApprovalActionEDiscoveryItemExport,
		ApprovalActionSystemAdminGrant,
		ApprovalActionDomainDelete,
		ApprovalActionArchivePurge,
		ApprovalActionLitigationHoldRemove,
		ApprovalActionAliasCreate:
		return true
	default:
		return false
	}
}

// RequiresApproval reports whether dual-control approval is active for action.
func (s ApprovalSettings) RequiresApproval(action string) bool {
	if !s.Enabled {
		return false
	}
	key := ApprovalSettingKey(action)
	return slices.Contains(s.RequiredActions, key)
}

// NormalizeAndValidateApprovalSettings fills zero defaults and validates ranges and action keys.
func NormalizeAndValidateApprovalSettings(s ApprovalSettings) (ApprovalSettings, error) {
	if s.TTLHours == 0 {
		s.TTLHours = DefApprovalTTLHours
	}
	if s.TTLHours < MinApprovalTTLHours || s.TTLHours > MaxApprovalTTLHours {
		return ApprovalSettings{}, ErrInvalidApprovalSettings
	}
	if s.MinReasonLen < MinApprovalReasonLen || s.MinReasonLen > MaxApprovalReasonLen {
		return ApprovalSettings{}, ErrInvalidApprovalSettings
	}
	actions, err := normalizeApprovalActions(s.RequiredActions)
	if err != nil {
		return ApprovalSettings{}, err
	}
	s.RequiredActions = actions
	return s, nil
}

func normalizeApprovalActions(raw []string) ([]string, error) {
	if raw == nil {
		return append([]string(nil), DefaultApprovalActions...), nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		key := strings.ToLower(strings.TrimSpace(entry))
		if key == "" {
			continue
		}
		if !slices.Contains(DefaultApprovalActions, key) {
			return nil, fmt.Errorf("%w: unknown action %q", ErrInvalidApprovalSettings, key)
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, key)
	}
	slices.Sort(out)
	return out, nil
}

func splitApprovalActions(csv string) []string {
	parts := strings.Split(csv, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	slices.Sort(out)
	return out
}

// GetApprovalSettings returns the global dual-control configuration.
func (d *SQLDirectory) GetApprovalSettings() (ApprovalSettings, bool, error) {
	var (
		enabled int
		csv     string
		s       ApprovalSettings
	)
	err := d.db.QueryRow(
		`SELECT enabled, ttl_hours, min_reason_len, required_actions, updated_at
		   FROM admin_approval_settings WHERE id = 1`,
	).Scan(&enabled, &s.TTLHours, &s.MinReasonLen, &csv, &s.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultApprovalSettings(), false, nil
	}
	if err != nil {
		return ApprovalSettings{}, false, err
	}
	s.Enabled = enabled != 0
	s.RequiredActions = splitApprovalActions(csv)
	return s, true, nil
}

// SetApprovalSettings validates and stores the global dual-control configuration.
func (d *SQLDirectory) SetApprovalSettings(s ApprovalSettings) error {
	norm, err := NormalizeAndValidateApprovalSettings(s)
	if err != nil {
		return err
	}
	now := time.Now().Unix()
	csv := strings.Join(norm.RequiredActions, ",")
	_, err = d.db.Exec(
		`INSERT INTO admin_approval_settings (id, enabled, ttl_hours, min_reason_len, required_actions, updated_at)
		 VALUES (1, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   enabled = VALUES(enabled),
		   ttl_hours = VALUES(ttl_hours),
		   min_reason_len = VALUES(min_reason_len),
		   required_actions = VALUES(required_actions),
		   updated_at = VALUES(updated_at)`,
		boolInt(norm.Enabled), norm.TTLHours, norm.MinReasonLen, csv, now,
	)
	return err
}

// CreateApprovalRequest validates and queues a pending dual-control approval request.
func (d *SQLDirectory) CreateApprovalRequest(in ApprovalRequest) (ApprovalRequest, error) {
	cfg, _, err := d.GetApprovalSettings()
	if err != nil {
		return ApprovalRequest{}, err
	}
	norm, err := normalizeNewApprovalRequest(in, cfg, time.Now())
	if err != nil {
		return ApprovalRequest{}, err
	}
	res, err := d.db.Exec(
		`INSERT INTO admin_approval_requests
		   (action, setting_key, target_type, target_label, scope_domain_id, scope_org_id,
		    payload_json, reason, status, requested_by_user_id, requested_by_login,
		    decided_by_login, decision_note, result_json, error_text, created_at, updated_at, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', '', '', '', ?, ?, ?)`,
		norm.Action, norm.SettingKey, norm.TargetType, norm.TargetLabel, norm.ScopeDomainID, norm.ScopeOrgID,
		norm.PayloadJSON, norm.Reason, ApprovalStatusPending, norm.RequestedByUserID, norm.RequestedByLogin,
		norm.CreatedAt, norm.UpdatedAt, norm.ExpiresAt,
	)
	if err != nil {
		return ApprovalRequest{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return ApprovalRequest{}, err
	}
	norm.ID = id
	norm.Status = ApprovalStatusPending
	return norm, nil
}

func normalizeNewApprovalRequest(in ApprovalRequest, cfg ApprovalSettings, now time.Time) (ApprovalRequest, error) {
	in.Action = strings.ToLower(strings.TrimSpace(in.Action))
	if !ValidApprovalAction(in.Action) {
		return ApprovalRequest{}, fmt.Errorf("%w: unsupported action", ErrInvalidApprovalRequest)
	}
	in.SettingKey = ApprovalSettingKey(in.Action)
	in.TargetType = strings.ToLower(strings.TrimSpace(in.TargetType))
	in.TargetLabel = strings.TrimSpace(in.TargetLabel)
	in.RequestedByLogin = strings.ToLower(strings.TrimSpace(in.RequestedByLogin))
	in.Reason = strings.TrimSpace(in.Reason)
	if in.TargetType == "" || in.TargetLabel == "" || in.RequestedByUserID <= 0 || in.RequestedByLogin == "" {
		return ApprovalRequest{}, fmt.Errorf("%w: missing target or requester", ErrInvalidApprovalRequest)
	}
	if !json.Valid([]byte(in.PayloadJSON)) {
		return ApprovalRequest{}, fmt.Errorf("%w: payload_json must be valid JSON", ErrInvalidApprovalRequest)
	}
	if len([]rune(in.Reason)) < cfg.MinReasonLen {
		return ApprovalRequest{}, ErrApprovalReasonTooShort
	}
	ttl := cfg.TTLHours
	if ttl < MinApprovalTTLHours {
		ttl = DefApprovalTTLHours
	}
	in.CreatedAt = now.Unix()
	in.UpdatedAt = in.CreatedAt
	in.ExpiresAt = now.Add(time.Duration(ttl) * time.Hour).Unix()
	return in, nil
}

// ExpireDueApprovalRequests flips overdue pending requests to expired.
func (d *SQLDirectory) ExpireDueApprovalRequests(now time.Time) (int64, error) {
	ts := now.Unix()
	res, err := d.db.Exec(
		`UPDATE admin_approval_requests SET status = ?, updated_at = ?
		  WHERE status = ? AND expires_at <= ?`,
		ApprovalStatusExpired, ts, ApprovalStatusPending, ts,
	)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

const approvalSelectCols = `id, action, setting_key, target_type, target_label,
	scope_domain_id, scope_org_id, payload_json, reason, status,
	requested_by_user_id, requested_by_login, decided_by_user_id, decided_by_login,
	decision_note, result_json, error_text, created_at, updated_at, expires_at,
	decided_at, executed_at`

func scanApprovalRequest(sc interface{ Scan(...any) error }) (ApprovalRequest, error) {
	var (
		r         ApprovalRequest
		decidedID sql.NullInt64
	)
	err := sc.Scan(
		&r.ID, &r.Action, &r.SettingKey, &r.TargetType, &r.TargetLabel,
		&r.ScopeDomainID, &r.ScopeOrgID, &r.PayloadJSON, &r.Reason, &r.Status,
		&r.RequestedByUserID, &r.RequestedByLogin, &decidedID, &r.DecidedByLogin,
		&r.DecisionNote, &r.ResultJSON, &r.ErrorText, &r.CreatedAt, &r.UpdatedAt, &r.ExpiresAt,
		&r.DecidedAt, &r.ExecutedAt,
	)
	if err != nil {
		return ApprovalRequest{}, err
	}
	if decidedID.Valid {
		r.DecidedByUserID = decidedID.Int64
	}
	return r, nil
}

// GetApprovalRequest returns one approval request after expiring overdue pending entries.
func (d *SQLDirectory) GetApprovalRequest(id int64) (ApprovalRequest, bool, error) {
	if _, err := d.ExpireDueApprovalRequests(time.Now()); err != nil {
		return ApprovalRequest{}, false, err
	}
	row := d.db.QueryRow(`SELECT `+approvalSelectCols+` FROM admin_approval_requests WHERE id = ?`, id)
	r, err := scanApprovalRequest(row)
	if errors.Is(err, sql.ErrNoRows) {
		return ApprovalRequest{}, false, nil
	}
	if err != nil {
		return ApprovalRequest{}, false, err
	}
	return r, true, nil
}

// ListApprovalRequests lists approval requests matching f, newest first.
func (d *SQLDirectory) ListApprovalRequests(f ApprovalFilter) (out []ApprovalRequest, err error) {
	if _, err = d.ExpireDueApprovalRequests(time.Now()); err != nil {
		return nil, err
	}
	query, args := buildApprovalListQuery(f)
	rows, err := d.db.Query(query, args...)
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

func buildApprovalListQuery(f ApprovalFilter) (string, []any) {
	query := `SELECT ` + approvalSelectCols + ` FROM admin_approval_requests`
	clauses := make([]string, 0, 2)
	args := make([]any, 0, 3)
	if st := strings.ToLower(strings.TrimSpace(f.Status)); st != "" {
		clauses = append(clauses, `status = ?`)
		args = append(args, st)
	}
	if act := strings.ToLower(strings.TrimSpace(f.Action)); act != "" {
		clauses = append(clauses, `action = ?`)
		args = append(args, act)
	}
	if len(clauses) > 0 {
		query += ` WHERE ` + strings.Join(clauses, ` AND `)
	}
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	query += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	return query, args
}

func trimTo(s string, max int) string {
	s = strings.TrimSpace(s)
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max])
}

func (d *SQLDirectory) diagnoseApprovalRejection(id, actorUserID int64, now time.Time, forbidSelf bool) error {
	cur, found, err := d.GetApprovalRequest(id)
	if err != nil {
		return err
	}
	if !found {
		return ErrApprovalNotFound
	}
	if cur.Status == ApprovalStatusExpired || (cur.Status == ApprovalStatusPending && cur.ExpiresAt <= now.Unix()) {
		return ErrApprovalExpired
	}
	if cur.Status != ApprovalStatusPending {
		return ErrApprovalInvalidTransition
	}
	if forbidSelf && cur.RequestedByUserID == actorUserID {
		return ErrApprovalSelfDecisionForbidden
	}
	return ErrApprovalInvalidTransition
}

// ClaimApprovalForExecution atomically moves a pending unexpired request to executing.
// It rejects self-approval in SQL so concurrent approvals cannot race or bypass separation of duties.
func (d *SQLDirectory) ClaimApprovalForExecution(id, approverUserID int64, approverLogin, note string, now time.Time) (ApprovalRequest, error) {
	if _, err := d.ExpireDueApprovalRequests(now); err != nil {
		return ApprovalRequest{}, err
	}
	ts := now.Unix()
	res, err := d.db.Exec(
		`UPDATE admin_approval_requests
		    SET status = ?, decided_by_user_id = ?, decided_by_login = ?,
		        decision_note = ?, decided_at = ?, updated_at = ?
		  WHERE id = ? AND status = ? AND expires_at > ? AND requested_by_user_id <> ?`,
		ApprovalStatusExecuting, approverUserID, strings.ToLower(strings.TrimSpace(approverLogin)),
		trimTo(note, maxApprovalNoteLen), ts, ts,
		id, ApprovalStatusPending, ts, approverUserID,
	)
	if err != nil {
		return ApprovalRequest{}, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return ApprovalRequest{}, err
	}
	if affected == 0 {
		return ApprovalRequest{}, d.diagnoseApprovalRejection(id, approverUserID, now, true)
	}
	req, found, err := d.GetApprovalRequest(id)
	if err != nil {
		return ApprovalRequest{}, err
	}
	if !found {
		return ApprovalRequest{}, ErrApprovalNotFound
	}
	return req, nil
}

// CompleteApprovalExecution records the outcome of an executing approval request.
func (d *SQLDirectory) CompleteApprovalExecution(id int64, resultJSON string, execErr error) (ApprovalRequest, error) {
	now := time.Now().Unix()
	status := ApprovalStatusExecuted
	errText := ""
	if execErr != nil {
		status = ApprovalStatusFailed
		errText = trimTo(execErr.Error(), maxApprovalErrLen)
	}
	if resultJSON == "" {
		resultJSON = "{}"
	}
	res, err := d.db.Exec(
		`UPDATE admin_approval_requests
		    SET status = ?, result_json = ?, error_text = ?, executed_at = ?, updated_at = ?
		  WHERE id = ? AND status = ?`,
		status, resultJSON, errText, now, now, id, ApprovalStatusExecuting,
	)
	if err != nil {
		return ApprovalRequest{}, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return ApprovalRequest{}, err
	}
	if affected == 0 {
		return ApprovalRequest{}, ErrApprovalInvalidTransition
	}
	req, found, err := d.GetApprovalRequest(id)
	if err != nil {
		return ApprovalRequest{}, err
	}
	if !found {
		return ApprovalRequest{}, ErrApprovalNotFound
	}
	return req, nil
}

// DenyApprovalRequest transitions a pending unexpired request to denied for a non-requester approver.
func (d *SQLDirectory) DenyApprovalRequest(id, approverUserID int64, approverLogin, note string, now time.Time) (ApprovalRequest, error) {
	if _, err := d.ExpireDueApprovalRequests(now); err != nil {
		return ApprovalRequest{}, err
	}
	ts := now.Unix()
	res, err := d.db.Exec(
		`UPDATE admin_approval_requests
		    SET status = ?, decided_by_user_id = ?, decided_by_login = ?,
		        decision_note = ?, decided_at = ?, updated_at = ?
		  WHERE id = ? AND status = ? AND expires_at > ? AND requested_by_user_id <> ?`,
		ApprovalStatusDenied, approverUserID, strings.ToLower(strings.TrimSpace(approverLogin)),
		trimTo(note, maxApprovalNoteLen), ts, ts,
		id, ApprovalStatusPending, ts, approverUserID,
	)
	if err != nil {
		return ApprovalRequest{}, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return ApprovalRequest{}, err
	}
	if affected == 0 {
		return ApprovalRequest{}, d.diagnoseApprovalRejection(id, approverUserID, now, true)
	}
	req, found, err := d.GetApprovalRequest(id)
	if err != nil {
		return ApprovalRequest{}, err
	}
	if !found {
		return ApprovalRequest{}, ErrApprovalNotFound
	}
	return req, nil
}

// CancelApprovalRequest lets the requester or a SystemAdmin cancel a pending request.
func (d *SQLDirectory) CancelApprovalRequest(id, actorUserID int64, actorLogin string, isSysAdmin bool, note string, now time.Time) (ApprovalRequest, error) {
	if _, err := d.ExpireDueApprovalRequests(now); err != nil {
		return ApprovalRequest{}, err
	}
	ts := now.Unix()
	query := `UPDATE admin_approval_requests
		    SET status = ?, decided_by_user_id = ?, decided_by_login = ?,
		        decision_note = ?, decided_at = ?, updated_at = ?
		  WHERE id = ? AND status = ? AND expires_at > ?`
	args := []any{
		ApprovalStatusCancelled, actorUserID, strings.ToLower(strings.TrimSpace(actorLogin)),
		trimTo(note, maxApprovalNoteLen), ts, ts,
		id, ApprovalStatusPending, ts,
	}
	if !isSysAdmin {
		query += ` AND requested_by_user_id = ?`
		args = append(args, actorUserID)
	}
	res, err := d.db.Exec(query, args...)
	if err != nil {
		return ApprovalRequest{}, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return ApprovalRequest{}, err
	}
	if affected == 0 {
		return ApprovalRequest{}, d.diagnoseApprovalRejection(id, actorUserID, now, false)
	}
	req, found, err := d.GetApprovalRequest(id)
	if err != nil {
		return ApprovalRequest{}, err
	}
	if !found {
		return ApprovalRequest{}, ErrApprovalNotFound
	}
	return req, nil
}
