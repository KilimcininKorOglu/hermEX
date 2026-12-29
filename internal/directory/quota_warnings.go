package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ErrInvalidQuotaWarningPolicy reports an invalid quota warning policy scope or configuration.
var ErrInvalidQuotaWarningPolicy = errors.New("directory: invalid quota warning policy")

// QuotaWarningPolicy defines an org- or domain-level override for automatic quota warnings.
type QuotaWarningPolicy struct {
	ID                int64  `json:"id"`
	ScopeType         string `json:"scope_type"`
	ScopeID           int64  `json:"scope_id"`
	Enabled           bool   `json:"enabled"`
	Thresholds        []int  `json:"thresholds"`
	CooldownHours     int    `json:"cooldown_hours"`
	NotifyAdmin       bool   `json:"notify_admin"`
	AdminThresholdPct int    `json:"admin_threshold_pct"`
	AdminEmail        string `json:"admin_email"`
	UpdatedBy         string `json:"updated_by"`
	UpdatedAt         int64  `json:"updated_at"`
}

// EffectiveQuotaWarningPolicy is the resolved policy for a mailbox domain.
type EffectiveQuotaWarningPolicy struct {
	ScopeType         string `json:"scope_type"`
	ScopeID           int64  `json:"scope_id"`
	Enabled           bool   `json:"enabled"`
	Thresholds        []int  `json:"thresholds"`
	CooldownHours     int    `json:"cooldown_hours"`
	NotifyAdmin       bool   `json:"notify_admin"`
	AdminThresholdPct int    `json:"admin_threshold_pct"`
	AdminEmail        string `json:"admin_email"`
}

// QuotaWarningStats summarizes active quota warnings across mailboxes.
type QuotaWarningStats struct {
	WarnedCount   int         `json:"warned_count"`
	CriticalCount int         `json:"critical_count"`
	ByThreshold   map[int]int `json:"by_threshold"`
}

// IsValidQuotaPolicyScope reports whether scopeType and scopeID target an org or domain.
func IsValidQuotaPolicyScope(scopeType string, scopeID int64) bool {
	if scopeID <= 0 {
		return false
	}
	return scopeType == BrandingScopeOrg || scopeType == BrandingScopeDomain
}

// ValidateQuotaWarningPolicy validates policy scope, thresholds, cooldown, and admin notice settings.
func ValidateQuotaWarningPolicy(p QuotaWarningPolicy) error {
	if !IsValidQuotaPolicyScope(p.ScopeType, p.ScopeID) {
		return fmt.Errorf("%w: invalid scope %s/%d", ErrInvalidQuotaWarningPolicy, p.ScopeType, p.ScopeID)
	}
	if _, err := NormalizeQuotaWarnThresholds(p.Thresholds, 0); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidQuotaWarningPolicy, err)
	}
	if p.CooldownHours < 1 || p.CooldownHours > 720 {
		return fmt.Errorf("%w: cooldown must be 1..720 hours", ErrInvalidQuotaWarningPolicy)
	}
	if p.AdminThresholdPct != 0 && (p.AdminThresholdPct < 50 || p.AdminThresholdPct > 100) {
		return fmt.Errorf("%w: admin threshold must be 50..100", ErrInvalidQuotaWarningPolicy)
	}
	if err := validateOptionalAdminEmail(p.AdminEmail); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidQuotaWarningPolicy, err)
	}
	return nil
}

// UpsertQuotaWarningPolicy creates or updates an org- or domain-level quota warning policy.
func (d *SQLDirectory) UpsertQuotaWarningPolicy(p QuotaWarningPolicy) (QuotaWarningPolicy, error) {
	p.ScopeType = strings.ToLower(strings.TrimSpace(p.ScopeType))
	p.AdminEmail = strings.TrimSpace(p.AdminEmail)
	p.UpdatedBy = strings.TrimSpace(p.UpdatedBy)
	if p.CooldownHours == 0 {
		p.CooldownHours = 24
	}
	if p.AdminThresholdPct == 0 {
		p.AdminThresholdPct = 95
	}
	if err := ValidateQuotaWarningPolicy(p); err != nil {
		return QuotaWarningPolicy{}, err
	}
	norm, err := NormalizeQuotaWarnThresholds(p.Thresholds, 0)
	if err != nil {
		return QuotaWarningPolicy{}, fmt.Errorf("%w: %w", ErrInvalidQuotaWarningPolicy, err)
	}
	enabled, notifyAdmin := boolToInt(p.Enabled), boolToInt(p.NotifyAdmin)
	now := time.Now().Unix()
	_, err = d.db.Exec(
		`INSERT INTO quota_warning_policies
		   (scope_type, scope_id, enabled, thresholds, cooldown_hours, notify_admin, admin_threshold_pct, admin_email, updated_by, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   enabled = VALUES(enabled),
		   thresholds = VALUES(thresholds),
		   cooldown_hours = VALUES(cooldown_hours),
		   notify_admin = VALUES(notify_admin),
		   admin_threshold_pct = VALUES(admin_threshold_pct),
		   admin_email = VALUES(admin_email),
		   updated_by = VALUES(updated_by),
		   updated_at = VALUES(updated_at)`,
		p.ScopeType, p.ScopeID, enabled, FormatQuotaWarnThresholds(norm),
		p.CooldownHours, notifyAdmin, p.AdminThresholdPct, p.AdminEmail, p.UpdatedBy, now,
	)
	if err != nil {
		return QuotaWarningPolicy{}, err
	}
	saved, ok, err := d.GetQuotaWarningPolicy(p.ScopeType, p.ScopeID)
	if err != nil {
		return QuotaWarningPolicy{}, err
	}
	if !ok {
		return QuotaWarningPolicy{}, fmt.Errorf("directory: saved quota warning policy %s/%d missing", p.ScopeType, p.ScopeID)
	}
	return saved, nil
}

// GetQuotaWarningPolicy returns one exact scoped policy override.
func (d *SQLDirectory) GetQuotaWarningPolicy(scopeType string, scopeID int64) (QuotaWarningPolicy, bool, error) {
	scopeType = strings.ToLower(strings.TrimSpace(scopeType))
	if !IsValidQuotaPolicyScope(scopeType, scopeID) {
		return QuotaWarningPolicy{}, false, nil
	}
	var p QuotaWarningPolicy
	var enabled, notifyAdmin int
	var csv string
	err := d.db.QueryRow(
		`SELECT id, scope_type, scope_id, enabled, thresholds, cooldown_hours, notify_admin, admin_threshold_pct, admin_email, updated_by, updated_at
		   FROM quota_warning_policies WHERE scope_type = ? AND scope_id = ?`,
		scopeType, scopeID,
	).Scan(&p.ID, &p.ScopeType, &p.ScopeID, &enabled, &csv, &p.CooldownHours, &notifyAdmin, &p.AdminThresholdPct, &p.AdminEmail, &p.UpdatedBy, &p.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return QuotaWarningPolicy{}, false, nil
	}
	if err != nil {
		return QuotaWarningPolicy{}, false, err
	}
	item, fErr := finalizeQuotaPolicy(p, enabled, notifyAdmin, csv)
	if fErr != nil {
		return QuotaWarningPolicy{}, false, fErr
	}
	return item, true, nil
}

// ListQuotaWarningPolicies returns stored overrides optionally filtered by scopeType and scopeID.
func (d *SQLDirectory) ListQuotaWarningPolicies(scopeType string, scopeID int64) (out []QuotaWarningPolicy, err error) {
	clauses := []string{"1=1"}
	var args []any
	if st := strings.ToLower(strings.TrimSpace(scopeType)); st != "" {
		clauses = append(clauses, "scope_type = ?")
		args = append(args, st)
	}
	if scopeID > 0 {
		clauses = append(clauses, "scope_id = ?")
		args = append(args, scopeID)
	}
	rows, err := d.db.Query(
		// #nosec G202 -- static SQL clause assembly; values are parameterized
		`SELECT id, scope_type, scope_id, enabled, thresholds, cooldown_hours, notify_admin, admin_threshold_pct, admin_email, updated_by, updated_at
		   FROM quota_warning_policies
		  WHERE `+strings.Join(clauses, " AND ")+`
		  ORDER BY scope_type, scope_id`,
		args...,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var p QuotaWarningPolicy
		var enabled, notifyAdmin int
		var csv string
		if sErr := rows.Scan(&p.ID, &p.ScopeType, &p.ScopeID, &enabled, &csv, &p.CooldownHours, &notifyAdmin, &p.AdminThresholdPct, &p.AdminEmail, &p.UpdatedBy, &p.UpdatedAt); sErr != nil {
			return nil, sErr
		}
		item, fErr := finalizeQuotaPolicy(p, enabled, notifyAdmin, csv)
		if fErr != nil {
			return nil, fErr
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// DeleteQuotaWarningPolicy deletes an org- or domain-level override policy.
func (d *SQLDirectory) DeleteQuotaWarningPolicy(scopeType string, scopeID int64) (bool, error) {
	scopeType = strings.ToLower(strings.TrimSpace(scopeType))
	if !IsValidQuotaPolicyScope(scopeType, scopeID) {
		return false, ErrInvalidQuotaWarningPolicy
	}
	res, err := d.db.Exec(`DELETE FROM quota_warning_policies WHERE scope_type = ? AND scope_id = ?`, scopeType, scopeID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ResolveQuotaWarningPolicy resolves effective policy along
// domain alias -> canonical domain -> organization -> global system settings.
func (d *SQLDirectory) ResolveQuotaWarningPolicy(domain string) (EffectiveQuotaWarningPolicy, error) {
	domID, orgID, _, foundDom, err := d.lookupBrandingDomainRow(domain)
	if err != nil {
		return EffectiveQuotaWarningPolicy{}, err
	}
	if foundDom {
		if pol, ok, pErr := d.GetQuotaWarningPolicy(BrandingScopeDomain, domID); pErr != nil {
			return EffectiveQuotaWarningPolicy{}, pErr
		} else if ok {
			return effectiveFromPolicy(pol), nil
		}
		if orgID > 0 {
			if pol, ok, oErr := d.GetQuotaWarningPolicy(BrandingScopeOrg, orgID); oErr != nil {
				return EffectiveQuotaWarningPolicy{}, oErr
			} else if ok {
				return effectiveFromPolicy(pol), nil
			}
		}
	}
	sysSet, _, err := d.GetSystemEmailSettings()
	if err != nil {
		return EffectiveQuotaWarningPolicy{}, err
	}
	return EffectiveQuotaWarningPolicy{
		ScopeType:         BrandingScopeGlobal,
		ScopeID:           0,
		Enabled:           sysSet.QuotaWarnEnabled,
		Thresholds:        append([]int(nil), sysSet.QuotaWarnThresholds...),
		CooldownHours:     sysSet.QuotaWarnCooldownHours,
		NotifyAdmin:       sysSet.QuotaWarnNotifyAdmin,
		AdminThresholdPct: sysSet.QuotaWarnAdminThresholdPct,
		AdminEmail:        sysSet.QuotaWarnAdminEmail,
	}, nil
}

// RecordQuotaWarningTierSent records a user warning tier delivery and optional admin escalation.
func (d *SQLDirectory) RecordQuotaWarningTierSent(userEmail, domainName string, usedBytes, limitBytes int64, pct, thresholdPct int, adminNotified bool, at time.Time) error {
	email := strings.ToLower(strings.TrimSpace(userEmail))
	dom := strings.ToLower(strings.TrimSpace(domainName))
	if dom == "" {
		dom = AddressDomain(email)
	}
	ts := at.Unix()
	adminAt := int64(0)
	adminTier := 0
	if adminNotified {
		adminAt = ts
		adminTier = thresholdPct
	}
	_, err := d.db.Exec(
		`INSERT INTO quota_warning_state
		   (user_email, domain_name, last_warned_at, last_used_bytes, last_limit_bytes, last_percent,
		    last_threshold_pct, last_admin_warned_at, last_admin_threshold_pct, warn_count, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
		 ON DUPLICATE KEY UPDATE
		   domain_name = VALUES(domain_name),
		   last_warned_at = VALUES(last_warned_at),
		   last_used_bytes = VALUES(last_used_bytes),
		   last_limit_bytes = VALUES(last_limit_bytes),
		   last_percent = VALUES(last_percent),
		   last_threshold_pct = VALUES(last_threshold_pct),
		   last_admin_warned_at = CASE WHEN ? > 0 THEN ? ELSE last_admin_warned_at END,
		   last_admin_threshold_pct = CASE WHEN ? > 0 THEN ? ELSE last_admin_threshold_pct END,
		   warn_count = warn_count + 1,
		   updated_at = VALUES(updated_at)`,
		email, dom, ts, usedBytes, limitBytes, pct, thresholdPct, adminAt, adminTier, ts,
		adminAt, adminAt, adminTier, adminTier,
	)
	return err
}

// ListQuotaWarningStates returns active quota warnings ordered by highest threshold then percent.
func (d *SQLDirectory) ListQuotaWarningStates(domainFilter string, minThreshold, limit int) (out []QuotaWarningState, err error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	clauses := []string{"1=1"}
	var args []any
	if dom := strings.ToLower(strings.TrimSpace(domainFilter)); dom != "" {
		clauses = append(clauses, "domain_name = ?")
		args = append(args, dom)
	}
	if minThreshold > 0 {
		clauses = append(clauses, "last_threshold_pct >= ?")
		args = append(args, minThreshold)
	}
	args = append(args, limit)
	rows, err := d.db.Query(
		// #nosec G202 -- static SQL clause assembly; values are parameterized
		`SELECT user_email, domain_name, last_warned_at, last_used_bytes, last_limit_bytes, last_percent,
		        last_threshold_pct, last_admin_warned_at, last_admin_threshold_pct, warn_count, updated_at
		   FROM quota_warning_state
		  WHERE `+strings.Join(clauses, " AND ")+`
		  ORDER BY last_threshold_pct DESC, last_percent DESC, last_warned_at DESC
		  LIMIT ?`,
		args...,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var st QuotaWarningState
		if sErr := rows.Scan(&st.UserEmail, &st.DomainName, &st.LastWarnedAt, &st.LastUsedBytes, &st.LastLimitBytes, &st.LastPercent,
			&st.LastThresholdPct, &st.LastAdminWarnedAt, &st.LastAdminThresholdPct, &st.WarnCount, &st.UpdatedAt); sErr != nil {
			return nil, sErr
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

// GetQuotaWarningStats aggregates counts of warned and critical (>=95%) mailboxes.
func (d *SQLDirectory) GetQuotaWarningStats() (st QuotaWarningStats, err error) {
	st.ByThreshold = map[int]int{}
	rows, err := d.db.Query(
		`SELECT last_threshold_pct, COUNT(*) FROM quota_warning_state GROUP BY last_threshold_pct`,
	)
	if err != nil {
		return st, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var tier, cnt int
		if sErr := rows.Scan(&tier, &cnt); sErr != nil {
			return st, sErr
		}
		st.ByThreshold[tier] = cnt
		st.WarnedCount += cnt
		if tier >= 95 {
			st.CriticalCount += cnt
		}
	}
	return st, rows.Err()
}

func finalizeQuotaPolicy(p QuotaWarningPolicy, enabled, notifyAdmin int, csv string) (QuotaWarningPolicy, error) {
	p.Enabled = enabled != 0
	p.NotifyAdmin = notifyAdmin != 0
	parsed, err := ParseQuotaWarnThresholds(csv)
	if err != nil {
		return QuotaWarningPolicy{}, err
	}
	norm, err := NormalizeQuotaWarnThresholds(parsed, 0)
	if err != nil {
		return QuotaWarningPolicy{}, err
	}
	p.Thresholds = norm
	if p.AdminThresholdPct == 0 {
		p.AdminThresholdPct = 95
	}
	return p, nil
}

func effectiveFromPolicy(p QuotaWarningPolicy) EffectiveQuotaWarningPolicy {
	return EffectiveQuotaWarningPolicy{
		ScopeType:         p.ScopeType,
		ScopeID:           p.ScopeID,
		Enabled:           p.Enabled,
		Thresholds:        append([]int(nil), p.Thresholds...),
		CooldownHours:     p.CooldownHours,
		NotifyAdmin:       p.NotifyAdmin,
		AdminThresholdPct: p.AdminThresholdPct,
		AdminEmail:        p.AdminEmail,
	}
}
