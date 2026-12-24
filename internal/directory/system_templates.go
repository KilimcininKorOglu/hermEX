package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"net/mail"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// System email template kind constants.
const (
	SystemTemplateOOF           = "oof"
	SystemTemplateQuarantine    = "quarantine"
	SystemTemplateWelcome       = "welcome"
	SystemTemplateQuotaWarn     = "quota_warning"
	SystemTemplateSecurityAlert = "security_alert"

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
	WelcomeAutoSend            bool   `json:"welcome_auto_send"`
	QuotaWarnEnabled           bool   `json:"quota_warn_enabled"`
	QuotaWarnThresholdPct      int    `json:"quota_warn_threshold_pct"`
	QuotaWarnThresholds        []int  `json:"quota_warn_thresholds"`
	QuotaWarnCooldownHours     int    `json:"quota_warn_cooldown_hours"`
	QuotaWarnIntervalMinutes   int    `json:"quota_warn_interval_minutes"`
	QuotaWarnNotifyAdmin       bool   `json:"quota_warn_notify_admin"`
	QuotaWarnAdminThresholdPct int    `json:"quota_warn_admin_threshold_pct"`
	QuotaWarnAdminEmail        string `json:"quota_warn_admin_email"`
	UpdatedAt                  int64  `json:"updated_at"`
}

// QuotaWarningState tracks the last quota warning delivered to a mailbox.
type QuotaWarningState struct {
	UserEmail             string `json:"user_email"`
	DomainName            string `json:"domain_name"`
	LastWarnedAt          int64  `json:"last_warned_at"`
	LastUsedBytes         int64  `json:"last_used_bytes"`
	LastLimitBytes        int64  `json:"last_limit_bytes"`
	LastPercent           int    `json:"last_percent"`
	LastThresholdPct      int    `json:"last_threshold_pct"`
	LastAdminWarnedAt     int64  `json:"last_admin_warned_at"`
	LastAdminThresholdPct int    `json:"last_admin_threshold_pct"`
	WarnCount             int    `json:"warn_count"`
	UpdatedAt             int64  `json:"updated_at"`
}

// DefaultQuotaWarnThresholds returns a copy of the default ascending threshold list.
func DefaultQuotaWarnThresholds() []int {
	return []int{80, 90, 95}
}

// DefaultSystemEmailSettings returns the safe default settings (welcome auto-send off).
func DefaultSystemEmailSettings() SystemEmailSettings {
	return SystemEmailSettings{
		WelcomeAutoSend:            false,
		QuotaWarnEnabled:           true,
		QuotaWarnThresholdPct:      80,
		QuotaWarnThresholds:        DefaultQuotaWarnThresholds(),
		QuotaWarnCooldownHours:     24,
		QuotaWarnIntervalMinutes:   60,
		QuotaWarnNotifyAdmin:       false,
		QuotaWarnAdminThresholdPct: 95,
		QuotaWarnAdminEmail:        "",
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

// IsValidSystemTemplateKind reports whether kind is one of the supported system email kinds.
func IsValidSystemTemplateKind(kind string) bool {
	switch kind {
	case SystemTemplateOOF, SystemTemplateQuarantine, SystemTemplateWelcome, SystemTemplateQuotaWarn, SystemTemplateSecurityAlert:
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

// NormalizeQuotaWarnThresholds validates and sorts 1..5 unique percentage thresholds in [50, 100].
// When thresholds is empty, a positive legacySingle value is preserved as a single-element slice,
// and when both are empty the default 80,90,95 thresholds are returned.
func NormalizeQuotaWarnThresholds(thresholds []int, legacySingle int) ([]int, error) {
	if len(thresholds) == 0 {
		if legacySingle > 0 {
			if legacySingle < 50 || legacySingle > 100 {
				return nil, errors.New("directory: quota warning threshold must be 50..100")
			}
			return []int{legacySingle}, nil
		}
		return DefaultQuotaWarnThresholds(), nil
	}
	if len(thresholds) > 5 {
		return nil, errors.New("directory: at most 5 quota warning thresholds are allowed")
	}
	seen := make(map[int]bool, len(thresholds))
	out := make([]int, 0, len(thresholds))
	for _, v := range thresholds {
		if v < 50 || v > 100 {
			return nil, errors.New("directory: quota warning thresholds must be 50..100")
		}
		if seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	slices.Sort(out)
	return out, nil
}

// ParseQuotaWarnThresholds parses a comma-separated list of quota thresholds.
func ParseQuotaWarnThresholds(csv string) ([]int, error) {
	raw := strings.TrimSpace(csv)
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		if trimmed == "" {
			continue
		}
		n, err := strconv.Atoi(trimmed)
		if err != nil {
			return nil, fmt.Errorf("directory: invalid quota warning threshold %q", trimmed)
		}
		out = append(out, n)
	}
	if len(out) == 0 {
		return nil, nil
	}
	return NormalizeQuotaWarnThresholds(out, 0)
}

// FormatQuotaWarnThresholds serializes thresholds as a compact comma-separated string.
func FormatQuotaWarnThresholds(thresholds []int) string {
	parts := make([]string, len(thresholds))
	for i, v := range thresholds {
		parts[i] = strconv.Itoa(v)
	}
	return strings.Join(parts, ",")
}

func validateOptionalAdminEmail(raw string) error {
	addr := strings.TrimSpace(raw)
	if addr == "" {
		return nil
	}
	if strings.ContainsAny(addr, "\r\n") || len(addr) > 255 {
		return errors.New("directory: invalid quota warning admin email")
	}
	parsed, err := mail.ParseAddress(addr)
	if err != nil || parsed.Address != addr || !strings.Contains(addr, "@") {
		return errors.New("directory: invalid quota warning admin email")
	}
	return nil
}

// ValidateSystemEmailSettings enforces safe bounds on quota warning policy values.
func ValidateSystemEmailSettings(s SystemEmailSettings) error {
	if err := validateQuotaThresholdSettings(s); err != nil {
		return err
	}
	if err := validateOptionalAdminEmail(s.QuotaWarnAdminEmail); err != nil {
		return err
	}
	return validateQuotaTimingSettings(s)
}

func validateQuotaThresholdSettings(s SystemEmailSettings) error {
	if s.QuotaWarnThresholdPct != 0 && (s.QuotaWarnThresholdPct < 50 || s.QuotaWarnThresholdPct > 100) {
		return errors.New("directory: quota warning threshold must be 50..100")
	}
	if _, err := NormalizeQuotaWarnThresholds(s.QuotaWarnThresholds, s.QuotaWarnThresholdPct); err != nil {
		return err
	}
	if s.QuotaWarnAdminThresholdPct != 0 && (s.QuotaWarnAdminThresholdPct < 50 || s.QuotaWarnAdminThresholdPct > 100) {
		return errors.New("directory: quota warning admin threshold must be 50..100")
	}
	return nil
}

func validateQuotaTimingSettings(s SystemEmailSettings) error {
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
	var welcome, quotaEn, notifyAdmin int
	var thresholdsCSV string
	err := d.db.QueryRow(
		`SELECT welcome_auto_send, quota_warn_enabled, quota_warn_threshold_pct, quota_warn_thresholds,
		        quota_warn_cooldown_hours, quota_warn_interval_minutes,
		        quota_warn_notify_admin, quota_warn_admin_threshold_pct, quota_warn_admin_email, updated_at
		   FROM system_email_settings WHERE id = 1`,
	).Scan(&welcome, &quotaEn, &s.QuotaWarnThresholdPct, &thresholdsCSV,
		&s.QuotaWarnCooldownHours, &s.QuotaWarnIntervalMinutes,
		&notifyAdmin, &s.QuotaWarnAdminThresholdPct, &s.QuotaWarnAdminEmail, &s.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultSystemEmailSettings(), false, nil
	}
	if err != nil {
		return SystemEmailSettings{}, false, err
	}
	s.WelcomeAutoSend = welcome != 0
	s.QuotaWarnEnabled = quotaEn != 0
	s.QuotaWarnNotifyAdmin = notifyAdmin != 0
	parsed, pErr := ParseQuotaWarnThresholds(thresholdsCSV)
	if pErr != nil {
		return SystemEmailSettings{}, false, pErr
	}
	norm, nErr := NormalizeQuotaWarnThresholds(parsed, s.QuotaWarnThresholdPct)
	if nErr != nil {
		return SystemEmailSettings{}, false, nErr
	}
	s.QuotaWarnThresholds = norm
	s.QuotaWarnThresholdPct = norm[0]
	if s.QuotaWarnAdminThresholdPct == 0 {
		s.QuotaWarnAdminThresholdPct = 95
	}
	return s, true, nil
}

// SetSystemEmailSettings validates and persists global system email settings.
func (d *SQLDirectory) SetSystemEmailSettings(s SystemEmailSettings) error {
	if err := ValidateSystemEmailSettings(s); err != nil {
		return err
	}
	norm, err := NormalizeQuotaWarnThresholds(s.QuotaWarnThresholds, s.QuotaWarnThresholdPct)
	if err != nil {
		return err
	}
	adminThreshold := s.QuotaWarnAdminThresholdPct
	if adminThreshold == 0 {
		adminThreshold = 95
	}
	welcome, quotaEn, notifyAdmin := 0, 0, 0
	if s.WelcomeAutoSend {
		welcome = 1
	}
	if s.QuotaWarnEnabled {
		quotaEn = 1
	}
	if s.QuotaWarnNotifyAdmin {
		notifyAdmin = 1
	}
	now := time.Now().Unix()
	_, err = d.db.Exec(
		`INSERT INTO system_email_settings
		   (id, welcome_auto_send, quota_warn_enabled, quota_warn_threshold_pct, quota_warn_thresholds,
		    quota_warn_cooldown_hours, quota_warn_interval_minutes,
		    quota_warn_notify_admin, quota_warn_admin_threshold_pct, quota_warn_admin_email, updated_at)
		 VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   welcome_auto_send = VALUES(welcome_auto_send),
		   quota_warn_enabled = VALUES(quota_warn_enabled),
		   quota_warn_threshold_pct = VALUES(quota_warn_threshold_pct),
		   quota_warn_thresholds = VALUES(quota_warn_thresholds),
		   quota_warn_cooldown_hours = VALUES(quota_warn_cooldown_hours),
		   quota_warn_interval_minutes = VALUES(quota_warn_interval_minutes),
		   quota_warn_notify_admin = VALUES(quota_warn_notify_admin),
		   quota_warn_admin_threshold_pct = VALUES(quota_warn_admin_threshold_pct),
		   quota_warn_admin_email = VALUES(quota_warn_admin_email),
		   updated_at = VALUES(updated_at)`,
		welcome, quotaEn, norm[0], FormatQuotaWarnThresholds(norm),
		s.QuotaWarnCooldownHours, s.QuotaWarnIntervalMinutes,
		notifyAdmin, adminThreshold, strings.TrimSpace(s.QuotaWarnAdminEmail), now,
	)
	return err
}

// GetQuotaWarningState reads the last delivered quota warning record for a user.
func (d *SQLDirectory) GetQuotaWarningState(userEmail string) (QuotaWarningState, bool, error) {
	email := strings.ToLower(strings.TrimSpace(userEmail))
	var st QuotaWarningState
	err := d.db.QueryRow(
		`SELECT user_email, domain_name, last_warned_at, last_used_bytes, last_limit_bytes, last_percent,
		        last_threshold_pct, last_admin_warned_at, last_admin_threshold_pct, warn_count, updated_at
		   FROM quota_warning_state WHERE user_email = ?`,
		email,
	).Scan(&st.UserEmail, &st.DomainName, &st.LastWarnedAt, &st.LastUsedBytes, &st.LastLimitBytes, &st.LastPercent,
		&st.LastThresholdPct, &st.LastAdminWarnedAt, &st.LastAdminThresholdPct, &st.WarnCount, &st.UpdatedAt)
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
	return d.RecordQuotaWarningTierSent(userEmail, AddressDomain(userEmail), usedBytes, limitBytes, pct, pct, false, at)
}

// ClearQuotaWarningState removes a user's warning state once usage drops below threshold.
func (d *SQLDirectory) ClearQuotaWarningState(userEmail string) error {
	email := strings.ToLower(strings.TrimSpace(userEmail))
	_, err := d.db.Exec(`DELETE FROM quota_warning_state WHERE user_email = ?`, email)
	return err
}
