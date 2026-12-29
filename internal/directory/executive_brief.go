package directory

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"slices"
	"strings"
	"time"
)

const (
	// ExecutiveBriefScopeGlobal covers every active domain and organization.
	ExecutiveBriefScopeGlobal = "global"
	// ExecutiveBriefScopeOrg covers every active domain attached to one organization.
	ExecutiveBriefScopeOrg = "org"
	// ExecutiveBriefScopeDomain covers one hosted domain.
	ExecutiveBriefScopeDomain = "domain"

	// MaxExecutiveBriefRecipients caps extra manual recipients per policy.
	MaxExecutiveBriefRecipients = 50
)

// ExecutiveBriefPolicy configures one automated weekly security and delivery brief.
type ExecutiveBriefPolicy struct {
	ID                int64    `json:"id"`
	Name              string   `json:"name"`
	ScopeType         string   `json:"scope_type"`
	ScopeID           int64    `json:"scope_id"`
	Enabled           bool     `json:"enabled"`
	DayOfWeek         int      `json:"day_of_week"`
	HourUTC           int      `json:"hour_utc"`
	MinuteUTC         int      `json:"minute_utc"`
	Lang              string   `json:"lang"`
	AutoIncludeAdmins bool     `json:"auto_include_admins"`
	ExtraRecipients   []string `json:"extra_recipients"`
	IncludePDF        bool     `json:"include_pdf"`
	LiveDNSChecks     bool     `json:"live_dns_checks"`
	LookbackDays      int      `json:"lookback_days"`
	NextRunAt         int64    `json:"next_run_at"`
	LastRunAt         int64    `json:"last_run_at"`
	LastStatus        string   `json:"last_status"`
	LastError         string   `json:"last_error"`
	CreatedBy         string   `json:"created_by"`
	CreatedAt         int64    `json:"created_at"`
	UpdatedAt         int64    `json:"updated_at"`
}

// ExecutiveBriefRun records one generated and optionally emailed executive brief.
type ExecutiveBriefRun struct {
	ID              int64    `json:"id"`
	PolicyID        int64    `json:"policy_id"`
	PolicyName      string   `json:"policy_name"`
	ScopeType       string   `json:"scope_type"`
	ScopeID         int64    `json:"scope_id"`
	TriggerType     string   `json:"trigger_type"`
	Lang            string   `json:"lang"`
	IncludePDF      bool     `json:"include_pdf"`
	PeriodStart     int64    `json:"period_start"`
	PeriodEnd       int64    `json:"period_end"`
	Recipients      []string `json:"recipients"`
	DeliveredCount  int      `json:"delivered_count"`
	FailedCount     int      `json:"failed_count"`
	ComplianceScore int      `json:"compliance_score"`
	BlockedThreats  int      `json:"blocked_threats"`
	DLPIncidents    int      `json:"dlp_incidents"`
	Status          string   `json:"status"`
	ErrorText       string   `json:"error_text"`
	ReportJSON      string   `json:"report_json,omitempty"`
	HTMLBody        string   `json:"-"`
	PDFBlob         []byte   `json:"-"`
	RequestedBy     string   `json:"requested_by"`
	CreatedAt       int64    `json:"created_at"`
}

// ExecutiveQuotaSnapshot stores one UTC daily storage snapshot per hosted domain.
type ExecutiveQuotaSnapshot struct {
	SnapshotDate   string `json:"snapshot_date"`
	DomainID       int64  `json:"domain_id"`
	UsedBytes      int64  `json:"used_bytes"`
	QuotaBytes     int64  `json:"quota_bytes"`
	MailboxCount   int    `json:"mailbox_count"`
	Over80PctCount int    `json:"over_80pct_count"`
	CreatedAt      int64  `json:"created_at"`
}

// ValidExecutiveBriefScope verifies scope_type and scope_id pairing.
func ValidExecutiveBriefScope(scopeType string, scopeID int64) bool {
	switch strings.ToLower(strings.TrimSpace(scopeType)) {
	case ExecutiveBriefScopeGlobal:
		return scopeID == 0
	case ExecutiveBriefScopeOrg, ExecutiveBriefScopeDomain:
		return scopeID > 0
	default:
		return false
	}
}

// NormalizeExecutiveBriefPolicy normalizes defaults, casing, and recipient list entries.
func NormalizeExecutiveBriefPolicy(in ExecutiveBriefPolicy) ExecutiveBriefPolicy {
	in.Name = strings.TrimSpace(in.Name)
	in.ScopeType = strings.ToLower(strings.TrimSpace(in.ScopeType))
	if in.ScopeType == "" {
		in.ScopeType = ExecutiveBriefScopeGlobal
	}
	in.Lang = strings.ToLower(strings.TrimSpace(in.Lang))
	if in.Lang == "" {
		in.Lang = "en"
	}
	if in.LookbackDays == 0 {
		in.LookbackDays = 7
	}
	in.ExtraRecipients = normalizeRecipientSlice(in.ExtraRecipients)
	return in
}

func normalizeRecipientSlice(in []string) []string {
	out := make([]string, 0, len(in))
	for i := range in {
		trimmed := strings.ToLower(strings.TrimSpace(in[i]))
		if trimmed == "" || slices.Contains(out, trimmed) {
			continue
		}
		out = append(out, trimmed)
	}
	return out
}

// ValidateExecutiveBriefPolicy validates all user-controlled policy fields.
func ValidateExecutiveBriefPolicy(in ExecutiveBriefPolicy) error {
	if in.Name == "" || len([]rune(in.Name)) > 128 {
		return errors.New("directory: policy name must be 1..128 characters")
	}
	if !ValidExecutiveBriefScope(in.ScopeType, in.ScopeID) {
		return errors.New("directory: invalid executive brief scope")
	}
	if err := validateBriefSchedule(in); err != nil {
		return err
	}
	return validateBriefRecipients(in.AutoIncludeAdmins, in.ExtraRecipients)
}

func validateBriefSchedule(in ExecutiveBriefPolicy) error {
	if in.DayOfWeek < 0 || in.DayOfWeek > 6 {
		return errors.New("directory: day_of_week must be 0..6")
	}
	if !validBriefUTCTime(in.HourUTC, in.MinuteUTC) {
		return errors.New("directory: invalid UTC send time")
	}
	if in.Lang != "en" && in.Lang != "tr" {
		return errors.New("directory: lang must be en or tr")
	}
	if in.LookbackDays < 1 || in.LookbackDays > 90 {
		return errors.New("directory: lookback_days must be 1..90")
	}
	return nil
}

func validBriefUTCTime(hour, minute int) bool {
	return hour >= 0 && hour <= 23 && minute >= 0 && minute <= 59
}

func validateBriefRecipients(autoAdmins bool, extra []string) error {
	if len(extra) > MaxExecutiveBriefRecipients {
		return fmt.Errorf("directory: extra_recipients exceeds limit %d", MaxExecutiveBriefRecipients)
	}
	for i := range extra {
		addr, err := mail.ParseAddress(extra[i])
		if err != nil || addr.Address == "" || !strings.Contains(addr.Address, "@") {
			return fmt.Errorf("directory: invalid recipient %q", extra[i])
		}
		if strings.ContainsAny(extra[i], "\r\n") {
			return errors.New("directory: recipient contains line break")
		}
	}
	if !autoAdmins && len(extra) == 0 {
		return errors.New("directory: policy requires auto_include_admins or at least one extra recipient")
	}
	return nil
}

// ComputeNextExecutiveBriefRun returns the next UTC Unix timestamp matching the weekly schedule strictly after now.
func ComputeNextExecutiveBriefRun(dayOfWeek, hourUTC, minuteUTC int, now time.Time) int64 {
	utc := now.UTC()
	dayOffset := (dayOfWeek - int(utc.Weekday()) + 7) % 7
	candidate := time.Date(utc.Year(), utc.Month(), utc.Day()+dayOffset, hourUTC, minuteUTC, 0, 0, time.UTC)
	if !candidate.After(utc) {
		candidate = candidate.AddDate(0, 0, 7)
	}
	return candidate.Unix()
}

// CreateExecutiveBriefPolicy validates, schedules, and inserts a new brief policy.
func (d *SQLDirectory) CreateExecutiveBriefPolicy(in ExecutiveBriefPolicy) (ExecutiveBriefPolicy, error) {
	p := NormalizeExecutiveBriefPolicy(in)
	if err := ValidateExecutiveBriefPolicy(p); err != nil {
		return ExecutiveBriefPolicy{}, err
	}
	recJSON, err := json.Marshal(p.ExtraRecipients)
	if err != nil {
		return ExecutiveBriefPolicy{}, err
	}
	now := time.Now().UTC()
	p.CreatedAt = now.Unix()
	p.UpdatedAt = now.Unix()
	if p.Enabled {
		p.NextRunAt = ComputeNextExecutiveBriefRun(p.DayOfWeek, p.HourUTC, p.MinuteUTC, now)
	}
	res, err := d.db.Exec(
		`INSERT INTO executive_brief_policies
		 (name, scope_type, scope_id, enabled, day_of_week, hour_utc, minute_utc, lang,
		  auto_include_admins, extra_recipients_json, include_pdf, live_dns_checks, lookback_days,
		  next_run_at, last_run_at, last_status, last_error, created_by, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, '', '', ?, ?, ?)`,
		p.Name, p.ScopeType, p.ScopeID, boolToInt(p.Enabled), p.DayOfWeek, p.HourUTC, p.MinuteUTC, p.Lang,
		boolToInt(p.AutoIncludeAdmins), string(recJSON), boolToInt(p.IncludePDF), boolToInt(p.LiveDNSChecks), p.LookbackDays,
		p.NextRunAt, capString(p.CreatedBy, 320), p.CreatedAt, p.UpdatedAt,
	)
	if err != nil {
		return ExecutiveBriefPolicy{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return ExecutiveBriefPolicy{}, err
	}
	p.ID = id
	return p, nil
}

// UpdateExecutiveBriefPolicy validates, reschedules, and updates an existing policy.
func (d *SQLDirectory) UpdateExecutiveBriefPolicy(in ExecutiveBriefPolicy) (ExecutiveBriefPolicy, bool, error) {
	if in.ID <= 0 {
		return ExecutiveBriefPolicy{}, false, errors.New("directory: invalid policy id")
	}
	p := NormalizeExecutiveBriefPolicy(in)
	if err := ValidateExecutiveBriefPolicy(p); err != nil {
		return ExecutiveBriefPolicy{}, false, err
	}
	recJSON, err := json.Marshal(p.ExtraRecipients)
	if err != nil {
		return ExecutiveBriefPolicy{}, false, err
	}
	now := time.Now().UTC()
	p.UpdatedAt = now.Unix()
	if p.Enabled {
		p.NextRunAt = ComputeNextExecutiveBriefRun(p.DayOfWeek, p.HourUTC, p.MinuteUTC, now)
	} else {
		p.NextRunAt = 0
	}
	res, err := d.db.Exec(
		`UPDATE executive_brief_policies
		 SET name = ?, scope_type = ?, scope_id = ?, enabled = ?, day_of_week = ?, hour_utc = ?, minute_utc = ?,
		     lang = ?, auto_include_admins = ?, extra_recipients_json = ?, include_pdf = ?, live_dns_checks = ?,
		     lookback_days = ?, next_run_at = ?, updated_at = ?
		 WHERE id = ?`,
		p.Name, p.ScopeType, p.ScopeID, boolToInt(p.Enabled), p.DayOfWeek, p.HourUTC, p.MinuteUTC,
		p.Lang, boolToInt(p.AutoIncludeAdmins), string(recJSON), boolToInt(p.IncludePDF), boolToInt(p.LiveDNSChecks),
		p.LookbackDays, p.NextRunAt, p.UpdatedAt, p.ID,
	)
	if err != nil {
		return ExecutiveBriefPolicy{}, false, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return ExecutiveBriefPolicy{}, false, err
	}
	if affected == 0 {
		return d.GetExecutiveBriefPolicy(p.ID)
	}
	return d.GetExecutiveBriefPolicy(p.ID)
}

// DeleteExecutiveBriefPolicy deletes a policy by id.
func (d *SQLDirectory) DeleteExecutiveBriefPolicy(id int64) (bool, error) {
	if id <= 0 {
		return false, nil
	}
	res, err := d.db.Exec(`DELETE FROM executive_brief_policies WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	affected, err := res.RowsAffected()
	return affected > 0, err
}

// GetExecutiveBriefPolicy loads one policy by id.
func (d *SQLDirectory) GetExecutiveBriefPolicy(id int64) (ExecutiveBriefPolicy, bool, error) {
	row := d.db.QueryRow(briefPolicySelect+` WHERE id = ?`, id)
	p, err := scanExecutiveBriefPolicy(row)
	if errors.Is(err, sql.ErrNoRows) {
		return ExecutiveBriefPolicy{}, false, nil
	}
	if err != nil {
		return ExecutiveBriefPolicy{}, false, err
	}
	return p, true, nil
}

// ListExecutiveBriefPolicies lists every configured policy ordered by scope and id.
func (d *SQLDirectory) ListExecutiveBriefPolicies() (out []ExecutiveBriefPolicy, err error) {
	rows, err := d.db.Query(briefPolicySelect + ` ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	return scanExecutiveBriefPolicyRows(rows)
}

// ListDueExecutiveBriefPolicies returns enabled policies due at or before nowUnix.
func (d *SQLDirectory) ListDueExecutiveBriefPolicies(nowUnix int64) (out []ExecutiveBriefPolicy, err error) {
	rows, err := d.db.Query(briefPolicySelect+` WHERE enabled = 1 AND next_run_at > 0 AND next_run_at <= ? ORDER BY next_run_at ASC, id ASC`, nowUnix)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	return scanExecutiveBriefPolicyRows(rows)
}

// MarkExecutiveBriefPolicyRun records execution outcome and advances next_run_at.
func (d *SQLDirectory) MarkExecutiveBriefPolicyRun(id int64, status, errText string, ranAt, nextRunAt int64) error {
	_, err := d.db.Exec(
		`UPDATE executive_brief_policies SET last_run_at = ?, last_status = ?, last_error = ?, next_run_at = ?, updated_at = ? WHERE id = ?`,
		ranAt, capString(status, 24), capString(errText, 512), nextRunAt, ranAt, id,
	)
	return err
}

const briefPolicySelect = `SELECT id, name, scope_type, scope_id, enabled, day_of_week, hour_utc, minute_utc,
	lang, auto_include_admins, extra_recipients_json, include_pdf, live_dns_checks, lookback_days,
	next_run_at, last_run_at, last_status, last_error, created_by, created_at, updated_at
	FROM executive_brief_policies`

func scanExecutiveBriefPolicyRows(rows *sql.Rows) ([]ExecutiveBriefPolicy, error) {
	out := make([]ExecutiveBriefPolicy, 0)
	for rows.Next() {
		p, err := scanExecutiveBriefPolicy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func scanExecutiveBriefPolicy(s rowScanner) (ExecutiveBriefPolicy, error) {
	var p ExecutiveBriefPolicy
	var enabled, autoAdmins, includePDF, liveDNS int
	var recRaw string
	err := s.Scan(
		&p.ID, &p.Name, &p.ScopeType, &p.ScopeID, &enabled, &p.DayOfWeek, &p.HourUTC, &p.MinuteUTC,
		&p.Lang, &autoAdmins, &recRaw, &includePDF, &liveDNS, &p.LookbackDays,
		&p.NextRunAt, &p.LastRunAt, &p.LastStatus, &p.LastError, &p.CreatedBy, &p.CreatedAt, &p.UpdatedAt,
	)
	if err != nil {
		return ExecutiveBriefPolicy{}, err
	}
	p.Enabled = enabled != 0
	p.AutoIncludeAdmins = autoAdmins != 0
	p.IncludePDF = includePDF != 0
	p.LiveDNSChecks = liveDNS != 0
	if recRaw != "" {
		if jErr := json.Unmarshal([]byte(recRaw), &p.ExtraRecipients); jErr != nil {
			return ExecutiveBriefPolicy{}, fmt.Errorf("directory: decode executive brief recipients: %w", jErr)
		}
	}
	if p.ExtraRecipients == nil {
		p.ExtraRecipients = []string{}
	}
	return p, nil
}

// RecordExecutiveBriefRun inserts one generated brief history row including rendered HTML and PDF.
func (d *SQLDirectory) RecordExecutiveBriefRun(r ExecutiveBriefRun) (ExecutiveBriefRun, error) {
	rec := normalizeRecipientSlice(r.Recipients)
	recJSON, err := json.Marshal(rec)
	if err != nil {
		return ExecutiveBriefRun{}, err
	}
	r.Recipients = rec
	if r.CreatedAt == 0 {
		r.CreatedAt = time.Now().UTC().Unix()
	}
	pdf := r.PDFBlob
	if pdf == nil {
		pdf = []byte{}
	}
	res, err := d.db.Exec(
		`INSERT INTO executive_brief_runs
		 (policy_id, policy_name, scope_type, scope_id, trigger_type, lang, include_pdf,
		  period_start, period_end, recipients_json, delivered_count, failed_count,
		  compliance_score, blocked_threats, dlp_incidents, status, error_text,
		  report_json, html_body, pdf_blob, requested_by, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.PolicyID, capString(r.PolicyName, 128), r.ScopeType, r.ScopeID, capString(r.TriggerType, 24),
		capString(r.Lang, 8), boolToInt(r.IncludePDF), r.PeriodStart, r.PeriodEnd, string(recJSON),
		r.DeliveredCount, r.FailedCount, r.ComplianceScore, r.BlockedThreats, r.DLPIncidents,
		capString(r.Status, 24), capString(r.ErrorText, 512), r.ReportJSON, r.HTMLBody, pdf,
		capString(r.RequestedBy, 320), r.CreatedAt,
	)
	if err != nil {
		return ExecutiveBriefRun{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return ExecutiveBriefRun{}, err
	}
	r.ID = id
	return r, nil
}

// ListExecutiveBriefRuns returns run metadata ordered newest first (omitting heavy HTML/PDF blobs).
func (d *SQLDirectory) ListExecutiveBriefRuns(policyID int64, limit int) (out []ExecutiveBriefRun, err error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	query := `SELECT id, policy_id, policy_name, scope_type, scope_id, trigger_type, lang, include_pdf,
		period_start, period_end, recipients_json, delivered_count, failed_count,
		compliance_score, blocked_threats, dlp_incidents, status, error_text,
		'', '', '', requested_by, created_at
		FROM executive_brief_runs`
	args := []any{}
	if policyID > 0 {
		query += ` WHERE policy_id = ?`
		args = append(args, policyID)
	}
	query += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := d.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = make([]ExecutiveBriefRun, 0)
	for rows.Next() {
		r, sErr := scanExecutiveBriefRun(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetExecutiveBriefRun loads one full run row including ReportJSON, HTMLBody, and PDFBlob.
func (d *SQLDirectory) GetExecutiveBriefRun(id int64) (ExecutiveBriefRun, bool, error) {
	row := d.db.QueryRow(
		`SELECT id, policy_id, policy_name, scope_type, scope_id, trigger_type, lang, include_pdf,
		 period_start, period_end, recipients_json, delivered_count, failed_count,
		 compliance_score, blocked_threats, dlp_incidents, status, error_text,
		 report_json, html_body, pdf_blob, requested_by, created_at
		 FROM executive_brief_runs WHERE id = ?`, id)
	r, err := scanExecutiveBriefRun(row)
	if errors.Is(err, sql.ErrNoRows) {
		return ExecutiveBriefRun{}, false, nil
	}
	if err != nil {
		return ExecutiveBriefRun{}, false, err
	}
	return r, true, nil
}

// PruneExecutiveBriefRuns deletes runs older than cutoffUnix.
func (d *SQLDirectory) PruneExecutiveBriefRuns(cutoffUnix int64) (int64, error) {
	res, err := d.db.Exec(`DELETE FROM executive_brief_runs WHERE created_at < ?`, cutoffUnix)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func scanExecutiveBriefRun(s rowScanner) (ExecutiveBriefRun, error) {
	var r ExecutiveBriefRun
	var includePDF int
	var recRaw string
	err := s.Scan(
		&r.ID, &r.PolicyID, &r.PolicyName, &r.ScopeType, &r.ScopeID, &r.TriggerType, &r.Lang, &includePDF,
		&r.PeriodStart, &r.PeriodEnd, &recRaw, &r.DeliveredCount, &r.FailedCount,
		&r.ComplianceScore, &r.BlockedThreats, &r.DLPIncidents, &r.Status, &r.ErrorText,
		&r.ReportJSON, &r.HTMLBody, &r.PDFBlob, &r.RequestedBy, &r.CreatedAt,
	)
	if err != nil {
		return ExecutiveBriefRun{}, err
	}
	r.IncludePDF = includePDF != 0
	if recRaw != "" {
		if jErr := json.Unmarshal([]byte(recRaw), &r.Recipients); jErr != nil {
			return ExecutiveBriefRun{}, fmt.Errorf("directory: decode run recipients: %w", jErr)
		}
	}
	if r.Recipients == nil {
		r.Recipients = []string{}
	}
	return r, nil
}

// UpsertExecutiveQuotaSnapshot stores one UTC daily quota snapshot for a domain.
func (d *SQLDirectory) UpsertExecutiveQuotaSnapshot(snap ExecutiveQuotaSnapshot) error {
	if len(snap.SnapshotDate) != 10 || snap.DomainID <= 0 {
		return errors.New("directory: invalid quota snapshot key")
	}
	if snap.CreatedAt == 0 {
		snap.CreatedAt = time.Now().UTC().Unix()
	}
	_, err := d.db.Exec(
		`INSERT INTO executive_quota_snapshots
		 (snapshot_date, domain_id, used_bytes, quota_bytes, mailbox_count, over_80pct_count, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   used_bytes = VALUES(used_bytes),
		   quota_bytes = VALUES(quota_bytes),
		   mailbox_count = VALUES(mailbox_count),
		   over_80pct_count = VALUES(over_80pct_count),
		   created_at = VALUES(created_at)`,
		snap.SnapshotDate, snap.DomainID, snap.UsedBytes, snap.QuotaBytes, snap.MailboxCount, snap.Over80PctCount, snap.CreatedAt,
	)
	return err
}

// ListExecutiveQuotaSnapshots returns aggregated daily quota snapshots across domainIDs starting at sinceDate (YYYY-MM-DD).
func (d *SQLDirectory) ListExecutiveQuotaSnapshots(domainIDs []int64, sinceDate string) (out []ExecutiveQuotaSnapshot, err error) {
	if len(domainIDs) == 0 {
		return []ExecutiveQuotaSnapshot{}, nil
	}
	placeholders, args := buildIDPlaceholders(domainIDs)
	// #nosec G202 -- placeholders is a list of "?" matching len(domainIDs)
	query := `SELECT snapshot_date, 0, SUM(used_bytes), SUM(quota_bytes), SUM(mailbox_count), SUM(over_80pct_count), MAX(created_at)
		FROM executive_quota_snapshots
		WHERE domain_id IN (` + placeholders + `) AND snapshot_date >= ?
		GROUP BY snapshot_date
		ORDER BY snapshot_date ASC`
	args = append(args, sinceDate)
	rows, err := d.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = make([]ExecutiveQuotaSnapshot, 0)
	for rows.Next() {
		var snap ExecutiveQuotaSnapshot
		if sErr := rows.Scan(&snap.SnapshotDate, &snap.DomainID, &snap.UsedBytes, &snap.QuotaBytes, &snap.MailboxCount, &snap.Over80PctCount, &snap.CreatedAt); sErr != nil {
			return nil, sErr
		}
		out = append(out, snap)
	}
	return out, rows.Err()
}

// ResolveExecutiveBriefRecipients expands auto-resolved scope administrators and merges extra recipients.
func (d *SQLDirectory) ResolveExecutiveBriefRecipients(scopeType string, scopeID int64, autoIncludeAdmins bool, extra []string) ([]string, error) {
	out := make([]string, 0, len(extra))
	if autoIncludeAdmins {
		admins, err := d.scopeAdminEmails(scopeType, scopeID)
		if err != nil {
			return nil, err
		}
		out = append(out, admins...)
	}
	out = append(out, extra...)
	return normalizeRecipientSlice(out), nil
}

func (d *SQLDirectory) scopeAdminEmails(scopeType string, scopeID int64) ([]string, error) {
	switch strings.ToLower(strings.TrimSpace(scopeType)) {
	case ExecutiveBriefScopeGlobal:
		return d.systemAdminEmails()
	case ExecutiveBriefScopeOrg:
		return d.orgAdminEmails(scopeID)
	case ExecutiveBriefScopeDomain:
		return d.DomainOrgAdminEmails(scopeID)
	default:
		return nil, fmt.Errorf("directory: unknown brief scope %q", scopeType)
	}
}

func (d *SQLDirectory) systemAdminEmails() (out []string, err error) {
	rows, err := d.db.Query(
		`SELECT DISTINCT u.username FROM admin_roles ar JOIN users u ON u.id = ar.user_id
		  WHERE ar.role = ? AND u.address_status = 0
		 UNION
		 SELECT DISTINCT u.username FROM user_roles ur
		   JOIN role_permissions rp ON rp.role_id = ur.role_id
		   JOIN users u ON u.id = ur.user_id
		  WHERE rp.permission IN (?, ?) AND u.address_status = 0`,
		AdminSystem, PermSystemAdmin, PermComplianceAdmin,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	return scanStringColumn(rows)
}

func (d *SQLDirectory) orgAdminEmails(orgID int64) (out []string, err error) {
	orgText := fmt.Sprintf("%d", orgID)
	rows, err := d.db.Query(
		`SELECT DISTINCT u.username FROM admin_roles ar JOIN users u ON u.id = ar.user_id
		  WHERE ar.role = ? AND ar.scope_id = ? AND u.address_status = 0
		 UNION
		 SELECT DISTINCT u.username FROM user_roles ur
		   JOIN role_permissions rp ON rp.role_id = ur.role_id
		   JOIN users u ON u.id = ur.user_id
		  WHERE rp.permission = ? AND (rp.params = '*' OR rp.params = ?) AND u.address_status = 0`,
		AdminOrg, orgID, PermOrgAdmin, orgText,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	return scanStringColumn(rows)
}

func scanStringColumn(rows *sql.Rows) ([]string, error) {
	out := make([]string, 0)
	for rows.Next() {
		var val string
		if err := rows.Scan(&val); err != nil {
			return nil, err
		}
		out = append(out, val)
	}
	return out, rows.Err()
}

func buildIDPlaceholders(ids []int64) (string, []any) {
	parts := make([]string, len(ids))
	args := make([]any, len(ids))
	for i := range ids {
		parts[i] = "?"
		args[i] = ids[i]
	}
	return strings.Join(parts, ","), args
}
