package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// System email template kind constants.
const (
	SystemTemplateOOF        = "oof"
	SystemTemplateQuarantine = "quarantine"
	SystemTemplateWelcome    = "welcome"
	SystemTemplateQuotaWarn  = "quota_warning"

	MaxSystemTemplateSubjectBytes = 512
	MaxSystemTemplateBodyBytes    = 64 * 1024
)

// ErrInvalidSystemEmailTemplate reports an invalid template scope, kind, or content.
var ErrInvalidSystemEmailTemplate = errors.New("directory: invalid system email template")

// SystemEmailTemplate stores a scoped HTML/text template override for system emails.
type SystemEmailTemplate struct {
	ID              int64  `json:"id"`
	ScopeType       string `json:"scope_type"`
	ScopeID         int64  `json:"scope_id"`
	Kind            string `json:"kind"`
	Enabled         bool   `json:"enabled"`
	SubjectTemplate string `json:"subject_template"`
	HTMLTemplate    string `json:"html_template"`
	TextTemplate    string `json:"text_template"`
	UpdatedBy       string `json:"updated_by"`
	UpdatedAt       int64  `json:"updated_at"`
}

// SystemEmailSettings holds global automation controls for welcome and quota warning emails.
type SystemEmailSettings struct {
	WelcomeAutoSend          bool  `json:"welcome_auto_send"`
	QuotaWarnEnabled         bool  `json:"quota_warn_enabled"`
	QuotaWarnThresholdPct    int   `json:"quota_warn_threshold_pct"`
	QuotaWarnCooldownHours   int   `json:"quota_warn_cooldown_hours"`
	QuotaWarnIntervalMinutes int   `json:"quota_warn_interval_minutes"`
	UpdatedAt                int64 `json:"updated_at"`
}

// QuotaWarningState tracks the last quota warning delivered to a mailbox.
type QuotaWarningState struct {
	UserEmail      string `json:"user_email"`
	LastWarnedAt   int64  `json:"last_warned_at"`
	LastUsedBytes  int64  `json:"last_used_bytes"`
	LastLimitBytes int64  `json:"last_limit_bytes"`
	LastPercent    int    `json:"last_percent"`
	WarnCount      int    `json:"warn_count"`
	UpdatedAt      int64  `json:"updated_at"`
}

// DefaultSystemEmailSettings returns the safe default settings (welcome auto-send off).
func DefaultSystemEmailSettings() SystemEmailSettings {
	return SystemEmailSettings{
		WelcomeAutoSend:          false,
		QuotaWarnEnabled:         true,
		QuotaWarnThresholdPct:    85,
		QuotaWarnCooldownHours:   24,
		QuotaWarnIntervalMinutes: 60,
	}
}

// IsValidSystemTemplateScope reports whether scopeType and scopeID are valid.
func IsValidSystemTemplateScope(scopeType string, scopeID int64) bool {
	switch scopeType {
	case BrandingScopeGlobal:
		return scopeID == 0
	case BrandingScopeOrg, BrandingScopeDomain:
		return scopeID > 0
	default:
		return false
	}
}

// IsValidSystemTemplateKind reports whether kind is one of the four system email kinds.
func IsValidSystemTemplateKind(kind string) bool {
	switch kind {
	case SystemTemplateOOF, SystemTemplateQuarantine, SystemTemplateWelcome, SystemTemplateQuotaWarn:
		return true
	default:
		return false
	}
}

// Validate checks scope, kind, UTF-8 validity, and byte limits for a template.
func (t SystemEmailTemplate) Validate() error {
	if !IsValidSystemTemplateScope(t.ScopeType, t.ScopeID) || !IsValidSystemTemplateKind(t.Kind) {
		return ErrInvalidSystemEmailTemplate
	}
	if !utf8.ValidString(t.SubjectTemplate) || len(t.SubjectTemplate) > MaxSystemTemplateSubjectBytes {
		return ErrInvalidSystemEmailTemplate
	}
	if strings.ContainsAny(t.SubjectTemplate, "\r\n") {
		return ErrInvalidSystemEmailTemplate
	}
	if !utf8.ValidString(t.HTMLTemplate) || len(t.HTMLTemplate) > MaxSystemTemplateBodyBytes {
		return ErrInvalidSystemEmailTemplate
	}
	if !utf8.ValidString(t.TextTemplate) || len(t.TextTemplate) > MaxSystemTemplateBodyBytes {
		return ErrInvalidSystemEmailTemplate
	}
	return nil
}

// ValidateSystemEmailSettings enforces safe bounds on quota warning policy values.
func ValidateSystemEmailSettings(s SystemEmailSettings) error {
	if s.QuotaWarnThresholdPct < 50 || s.QuotaWarnThresholdPct > 100 {
		return errors.New("directory: quota warning threshold must be 50..100")
	}
	if s.QuotaWarnCooldownHours < 1 || s.QuotaWarnCooldownHours > 720 {
		return errors.New("directory: quota warning cooldown must be 1..720 hours")
	}
	if s.QuotaWarnIntervalMinutes < 1 || s.QuotaWarnIntervalMinutes > 1440 {
		return errors.New("directory: quota warning interval must be 1..1440 minutes")
	}
	return nil
}

// UpsertSystemEmailTemplate creates or updates a scoped system email template.
func (d *SQLDirectory) UpsertSystemEmailTemplate(tpl SystemEmailTemplate) (SystemEmailTemplate, error) {
	tpl.ScopeType = strings.ToLower(strings.TrimSpace(tpl.ScopeType))
	tpl.Kind = strings.ToLower(strings.TrimSpace(tpl.Kind))
	tpl.UpdatedBy = strings.TrimSpace(tpl.UpdatedBy)
	if err := tpl.Validate(); err != nil {
		return SystemEmailTemplate{}, err
	}
	now := time.Now().Unix()
	enabled := 0
	if tpl.Enabled {
		enabled = 1
	}
	_, err := d.db.Exec(
		`INSERT INTO system_email_templates
		   (scope_type, scope_id, kind, enabled, subject_template, html_template, text_template, updated_by, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   enabled = VALUES(enabled),
		   subject_template = VALUES(subject_template),
		   html_template = VALUES(html_template),
		   text_template = VALUES(text_template),
		   updated_by = VALUES(updated_by),
		   updated_at = VALUES(updated_at)`,
		tpl.ScopeType, tpl.ScopeID, tpl.Kind, enabled, tpl.SubjectTemplate, tpl.HTMLTemplate, tpl.TextTemplate, tpl.UpdatedBy, now,
	)
	if err != nil {
		return SystemEmailTemplate{}, err
	}
	saved, ok, err := d.GetSystemEmailTemplate(tpl.ScopeType, tpl.ScopeID, tpl.Kind)
	if err != nil {
		return SystemEmailTemplate{}, err
	}
	if !ok {
		return SystemEmailTemplate{}, fmt.Errorf("directory: saved template %s/%d/%s missing", tpl.ScopeType, tpl.ScopeID, tpl.Kind)
	}
	return saved, nil
}

// GetSystemEmailTemplate returns one exact scoped template override.
func (d *SQLDirectory) GetSystemEmailTemplate(scopeType string, scopeID int64, kind string) (SystemEmailTemplate, bool, error) {
	scopeType = strings.ToLower(strings.TrimSpace(scopeType))
	kind = strings.ToLower(strings.TrimSpace(kind))
	if !IsValidSystemTemplateScope(scopeType, scopeID) || !IsValidSystemTemplateKind(kind) {
		return SystemEmailTemplate{}, false, nil
	}
	var t SystemEmailTemplate
	var enabled int
	err := d.db.QueryRow(
		`SELECT id, scope_type, scope_id, kind, enabled, subject_template, html_template, text_template, updated_by, updated_at
		   FROM system_email_templates
		  WHERE scope_type = ? AND scope_id = ? AND kind = ?`,
		scopeType, scopeID, kind,
	).Scan(&t.ID, &t.ScopeType, &t.ScopeID, &t.Kind, &enabled, &t.SubjectTemplate, &t.HTMLTemplate, &t.TextTemplate, &t.UpdatedBy, &t.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return SystemEmailTemplate{}, false, nil
	}
	if err != nil {
		return SystemEmailTemplate{}, false, err
	}
	t.Enabled = enabled != 0
	return t, true, nil
}

// ListSystemEmailTemplates returns stored templates optionally filtered by scope or kind.
func (d *SQLDirectory) ListSystemEmailTemplates(scopeType string, scopeID int64, kind string) (out []SystemEmailTemplate, err error) {
	clauses := []string{"1=1"}
	var args []any
	if s := strings.ToLower(strings.TrimSpace(scopeType)); s != "" {
		clauses = append(clauses, "scope_type = ?")
		args = append(args, s)
	}
	if scopeID > 0 {
		clauses = append(clauses, "scope_id = ?")
		args = append(args, scopeID)
	}
	if k := strings.ToLower(strings.TrimSpace(kind)); k != "" {
		clauses = append(clauses, "kind = ?")
		args = append(args, k)
	}
	rows, err := d.db.Query(
		`SELECT id, scope_type, scope_id, kind, enabled, subject_template, html_template, text_template, updated_by, updated_at
		   FROM system_email_templates
		  WHERE `+strings.Join(clauses, " AND ")+`
		  ORDER BY kind, scope_type, scope_id`,
		args...,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var t SystemEmailTemplate
		var enabled int
		if err := rows.Scan(&t.ID, &t.ScopeType, &t.ScopeID, &t.Kind, &enabled, &t.SubjectTemplate, &t.HTMLTemplate, &t.TextTemplate, &t.UpdatedBy, &t.UpdatedAt); err != nil {
			return nil, err
		}
		t.Enabled = enabled != 0
		out = append(out, t)
	}
	return out, rows.Err()
}

// DeleteSystemEmailTemplate deletes a scoped template override.
func (d *SQLDirectory) DeleteSystemEmailTemplate(scopeType string, scopeID int64, kind string) (bool, error) {
	scopeType = strings.ToLower(strings.TrimSpace(scopeType))
	kind = strings.ToLower(strings.TrimSpace(kind))
	if !IsValidSystemTemplateScope(scopeType, scopeID) || !IsValidSystemTemplateKind(kind) {
		return false, ErrInvalidSystemEmailTemplate
	}
	res, err := d.db.Exec(
		`DELETE FROM system_email_templates WHERE scope_type = ? AND scope_id = ? AND kind = ?`,
		scopeType, scopeID, kind,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ResolveSystemEmailTemplate resolves the winning template override along
// domain alias -> canonical domain -> organization -> global.
func (d *SQLDirectory) ResolveSystemEmailTemplate(domain, kind string) (SystemEmailTemplate, bool, error) {
	kind = strings.ToLower(strings.TrimSpace(kind))
	if !IsValidSystemTemplateKind(kind) {
		return SystemEmailTemplate{}, false, ErrInvalidSystemEmailTemplate
	}
	domID, orgID, _, foundDom, err := d.lookupBrandingDomainRow(domain)
	if err != nil {
		return SystemEmailTemplate{}, false, err
	}
	if foundDom {
		if tpl, ok, tErr := d.GetSystemEmailTemplate(BrandingScopeDomain, domID, kind); tErr != nil || ok {
			return tpl, ok, tErr
		}
		if orgID > 0 {
			if tpl, ok, oErr := d.GetSystemEmailTemplate(BrandingScopeOrg, orgID, kind); oErr != nil || ok {
				return tpl, ok, oErr
			}
		}
	}
	return d.GetSystemEmailTemplate(BrandingScopeGlobal, 0, kind)
}

// GetSystemEmailSettings reads global system email settings or defaults.
func (d *SQLDirectory) GetSystemEmailSettings() (SystemEmailSettings, bool, error) {
	var s SystemEmailSettings
	var welcome, quotaEn int
	err := d.db.QueryRow(
		`SELECT welcome_auto_send, quota_warn_enabled, quota_warn_threshold_pct, quota_warn_cooldown_hours, quota_warn_interval_minutes, updated_at
		   FROM system_email_settings WHERE id = 1`,
	).Scan(&welcome, &quotaEn, &s.QuotaWarnThresholdPct, &s.QuotaWarnCooldownHours, &s.QuotaWarnIntervalMinutes, &s.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultSystemEmailSettings(), false, nil
	}
	if err != nil {
		return SystemEmailSettings{}, false, err
	}
	s.WelcomeAutoSend = welcome != 0
	s.QuotaWarnEnabled = quotaEn != 0
	return s, true, nil
}

// SetSystemEmailSettings validates and persists global system email settings.
func (d *SQLDirectory) SetSystemEmailSettings(s SystemEmailSettings) error {
	if err := ValidateSystemEmailSettings(s); err != nil {
		return err
	}
	welcome, quotaEn := 0, 0
	if s.WelcomeAutoSend {
		welcome = 1
	}
	if s.QuotaWarnEnabled {
		quotaEn = 1
	}
	now := time.Now().Unix()
	_, err := d.db.Exec(
		`INSERT INTO system_email_settings
		   (id, welcome_auto_send, quota_warn_enabled, quota_warn_threshold_pct, quota_warn_cooldown_hours, quota_warn_interval_minutes, updated_at)
		 VALUES (1, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   welcome_auto_send = VALUES(welcome_auto_send),
		   quota_warn_enabled = VALUES(quota_warn_enabled),
		   quota_warn_threshold_pct = VALUES(quota_warn_threshold_pct),
		   quota_warn_cooldown_hours = VALUES(quota_warn_cooldown_hours),
		   quota_warn_interval_minutes = VALUES(quota_warn_interval_minutes),
		   updated_at = VALUES(updated_at)`,
		welcome, quotaEn, s.QuotaWarnThresholdPct, s.QuotaWarnCooldownHours, s.QuotaWarnIntervalMinutes, now,
	)
	return err
}

// GetQuotaWarningState reads the last delivered quota warning record for a user.
func (d *SQLDirectory) GetQuotaWarningState(userEmail string) (QuotaWarningState, bool, error) {
	email := strings.ToLower(strings.TrimSpace(userEmail))
	var st QuotaWarningState
	err := d.db.QueryRow(
		`SELECT user_email, last_warned_at, last_used_bytes, last_limit_bytes, last_percent, warn_count, updated_at
		   FROM quota_warning_state WHERE user_email = ?`,
		email,
	).Scan(&st.UserEmail, &st.LastWarnedAt, &st.LastUsedBytes, &st.LastLimitBytes, &st.LastPercent, &st.WarnCount, &st.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return QuotaWarningState{}, false, nil
	}
	if err != nil {
		return QuotaWarningState{}, false, err
	}
	return st, true, nil
}

// RecordQuotaWarningSent upserts the delivered warning timestamp and counters.
func (d *SQLDirectory) RecordQuotaWarningSent(userEmail string, usedBytes, limitBytes int64, pct int, at time.Time) error {
	email := strings.ToLower(strings.TrimSpace(userEmail))
	ts := at.Unix()
	_, err := d.db.Exec(
		`INSERT INTO quota_warning_state
		   (user_email, last_warned_at, last_used_bytes, last_limit_bytes, last_percent, warn_count, updated_at)
		 VALUES (?, ?, ?, ?, ?, 1, ?)
		 ON DUPLICATE KEY UPDATE
		   last_warned_at = VALUES(last_warned_at),
		   last_used_bytes = VALUES(last_used_bytes),
		   last_limit_bytes = VALUES(last_limit_bytes),
		   last_percent = VALUES(last_percent),
		   warn_count = warn_count + 1,
		   updated_at = VALUES(updated_at)`,
		email, ts, usedBytes, limitBytes, pct, ts,
	)
	return err
}

// ClearQuotaWarningState removes a user's warning state once usage drops below threshold.
func (d *SQLDirectory) ClearQuotaWarningState(userEmail string) error {
	email := strings.ToLower(strings.TrimSpace(userEmail))
	_, err := d.db.Exec(`DELETE FROM quota_warning_state WHERE user_email = ?`, email)
	return err
}
