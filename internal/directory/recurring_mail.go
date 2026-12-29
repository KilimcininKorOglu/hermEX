package directory

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Recurring scheduled email bounds, defaults, and lifecycle statuses.
const (
	DefaultRecurringMaxRules           = 50
	MaxRecurringRulesCap               = 500
	DefaultRecurringMinIntervalMin     = 15
	MaxRecurringMinIntervalMin         = 1440
	DefaultRecurringMaxRecipients      = 100
	MaxRecurringRecipientsCap          = 1000
	DefaultRecurringApprovalTimeoutMin = 1440
	MinRecurringApprovalTimeoutMin     = 15
	MaxRecurringApprovalTimeoutMin     = 10080
	MaxRecurringApprovalLeadMin        = 10080

	RecurringRuleActive    = "active"
	RecurringRulePaused    = "paused"
	RecurringRuleCompleted = "completed"

	RecurringRunAwaiting = "awaiting_approval"
	RecurringRunSent     = "sent"
	RecurringRunSkipped  = "skipped"
	RecurringRunExpired  = "expired"
	RecurringRunFailed   = "failed"

	maxRecurringNameLen    = 160
	maxRecurringSubjectLen = 512
	maxRecurringBodyLen    = 262144
	maxRecurringErrLen     = 512
)

// ErrRecurringRuleNotFound indicates the requested rule does not exist or belongs to another user.
var ErrRecurringRuleNotFound = errors.New("directory: recurring mail rule not found")

// ErrRecurringRunNotFound indicates the requested run does not exist or belongs to another user.
var ErrRecurringRunNotFound = errors.New("directory: recurring mail run not found")

// RecurringMailSettings stores global operator limits for recurring scheduled emails.
type RecurringMailSettings struct {
	Enabled                       bool  `json:"enabled"`
	MaxRulesPerUser               int   `json:"max_rules_per_user"`
	MinIntervalMinutes            int   `json:"min_interval_minutes"`
	MaxRecipientsPerRule          int   `json:"max_recipients_per_rule"`
	AllowExternal                 bool  `json:"allow_external"`
	DefaultApprovalTimeoutMinutes int   `json:"default_approval_timeout_minutes"`
	UpdatedAt                     int64 `json:"updated_at"`
}

// RecurringMailRule defines one user-owned recurring email schedule and template.
type RecurringMailRule struct {
	ID                     string   `json:"id"`
	UserID                 int64    `json:"user_id"`
	UserEmail              string   `json:"user_email"`
	FromAddr               string   `json:"from_addr"`
	MailboxPath            string   `json:"mailbox_path,omitempty"`
	Name                   string   `json:"name"`
	To                     []string `json:"to"`
	Cc                     []string `json:"cc,omitempty"`
	Bcc                    []string `json:"bcc,omitempty"`
	SubjectTemplate        string   `json:"subject_template"`
	BodyTemplate           string   `json:"body_template"`
	IsHTML                 bool     `json:"is_html"`
	SaveSentCopy           bool     `json:"save_sent_copy"`
	ScheduleKind           string   `json:"schedule_kind"`
	CronExpr               string   `json:"cron_expr"`
	Timezone               string   `json:"timezone"`
	StartsAt               int64    `json:"starts_at"`
	EndsAt                 int64    `json:"ends_at"`
	MaxOccurrences         int      `json:"max_occurrences"`
	OccurrenceCount        int      `json:"occurrence_count"`
	RequireApproval        bool     `json:"require_approval"`
	ApprovalLeadMinutes    int      `json:"approval_lead_minutes"`
	ApprovalTimeoutMinutes int      `json:"approval_timeout_minutes"`
	Status                 string   `json:"status"`
	NextRunAt              int64    `json:"next_run_at"`
	NextTriggerAt          int64    `json:"next_trigger_at"`
	LastRunAt              int64    `json:"last_run_at"`
	LastStatus             string   `json:"last_status,omitempty"`
	LastError              string   `json:"last_error,omitempty"`
	ClaimedBy              string   `json:"claimed_by,omitempty"`
	ClaimedAt              int64    `json:"claimed_at,omitempty"`
	CreatedAt              int64    `json:"created_at"`
	UpdatedAt              int64    `json:"updated_at"`
}

// RecurringMailRun records one triggered occurrence of a recurring mail rule.
type RecurringMailRun struct {
	ID                int64  `json:"id"`
	RuleID            string `json:"rule_id"`
	UserID            int64  `json:"user_id"`
	UserEmail         string `json:"user_email"`
	RunNumber         int    `json:"run_number"`
	ScheduledFor      int64  `json:"scheduled_for"`
	Status            string `json:"status"`
	DraftUID          uint32 `json:"draft_uid,omitempty"`
	RenderedSubject   string `json:"rendered_subject"`
	RenderedBody      string `json:"rendered_body,omitempty"`
	ApprovalExpiresAt int64  `json:"approval_expires_at,omitempty"`
	ExecutedAt        int64  `json:"executed_at,omitempty"`
	ErrorMsg          string `json:"error_msg,omitempty"`
	CreatedAt         int64  `json:"created_at"`
	UpdatedAt         int64  `json:"updated_at"`
}

// RecurringAdvanceUpdate carries the next scheduling state written alongside a new run.
type RecurringAdvanceUpdate struct {
	RuleID          string
	OccurrenceCount int
	NextRunAt       int64
	NextTriggerAt   int64
	LastRunAt       int64
	LastStatus      string
	LastError       string
	Status          string
}

// DefaultRecurringMailSettings returns the built-in recurring mail policy defaults.
func DefaultRecurringMailSettings() RecurringMailSettings {
	return RecurringMailSettings{
		Enabled:                       true,
		MaxRulesPerUser:               DefaultRecurringMaxRules,
		MinIntervalMinutes:            DefaultRecurringMinIntervalMin,
		MaxRecipientsPerRule:          DefaultRecurringMaxRecipients,
		AllowExternal:                 true,
		DefaultApprovalTimeoutMinutes: DefaultRecurringApprovalTimeoutMin,
	}
}

// ValidateRecurringMailSettings verifies operator-supplied policy bounds.
func ValidateRecurringMailSettings(st RecurringMailSettings) error {
	if st.MaxRulesPerUser < 1 || st.MaxRulesPerUser > MaxRecurringRulesCap {
		return fmt.Errorf("directory: max_rules_per_user must be 1..%d", MaxRecurringRulesCap)
	}
	if st.MinIntervalMinutes < 1 || st.MinIntervalMinutes > MaxRecurringMinIntervalMin {
		return fmt.Errorf("directory: min_interval_minutes must be 1..%d", MaxRecurringMinIntervalMin)
	}
	if st.MaxRecipientsPerRule < 1 || st.MaxRecipientsPerRule > MaxRecurringRecipientsCap {
		return fmt.Errorf("directory: max_recipients_per_rule must be 1..%d", MaxRecurringRecipientsCap)
	}
	if st.DefaultApprovalTimeoutMinutes < MinRecurringApprovalTimeoutMin || st.DefaultApprovalTimeoutMinutes > MaxRecurringApprovalTimeoutMin {
		return fmt.Errorf("directory: default_approval_timeout_minutes must be %d..%d", MinRecurringApprovalTimeoutMin, MaxRecurringApprovalTimeoutMin)
	}
	return nil
}

// GetRecurringMailSettings reads the global recurring mail policy row.
func (d *SQLDirectory) GetRecurringMailSettings() (RecurringMailSettings, bool, error) {
	var st RecurringMailSettings
	var enabled, allowExt int
	err := d.db.QueryRow(
		`SELECT enabled, max_rules_per_user, min_interval_minutes, max_recipients_per_rule,
		        allow_external, default_approval_timeout_minutes, updated_at
		   FROM recurring_mail_settings WHERE id = 1`,
	).Scan(&enabled, &st.MaxRulesPerUser, &st.MinIntervalMinutes, &st.MaxRecipientsPerRule,
		&allowExt, &st.DefaultApprovalTimeoutMinutes, &st.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultRecurringMailSettings(), false, nil
	}
	if err != nil {
		return RecurringMailSettings{}, false, err
	}
	st.Enabled = enabled != 0
	st.AllowExternal = allowExt != 0
	return st, true, nil
}

// SetRecurringMailSettings validates and persists the global recurring mail policy.
func (d *SQLDirectory) SetRecurringMailSettings(st RecurringMailSettings) error {
	if err := ValidateRecurringMailSettings(st); err != nil {
		return err
	}
	_, err := d.db.Exec(
		`INSERT INTO recurring_mail_settings (
		   id, enabled, max_rules_per_user, min_interval_minutes,
		   max_recipients_per_rule, allow_external, default_approval_timeout_minutes, updated_at
		 ) VALUES (1, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   enabled = VALUES(enabled),
		   max_rules_per_user = VALUES(max_rules_per_user),
		   min_interval_minutes = VALUES(min_interval_minutes),
		   max_recipients_per_rule = VALUES(max_recipients_per_rule),
		   allow_external = VALUES(allow_external),
		   default_approval_timeout_minutes = VALUES(default_approval_timeout_minutes),
		   updated_at = VALUES(updated_at)`,
		boolToInt(st.Enabled), st.MaxRulesPerUser, st.MinIntervalMinutes,
		st.MaxRecipientsPerRule, boolToInt(st.AllowExternal), st.DefaultApprovalTimeoutMinutes, time.Now().Unix(),
	)
	return err
}

func validateRecurringRule(r RecurringMailRule) error {
	if strings.TrimSpace(r.UserEmail) == "" || strings.TrimSpace(r.FromAddr) == "" {
		return errors.New("directory: recurring rule requires user and from addresses")
	}
	if strings.TrimSpace(r.Name) == "" || len(r.Name) > maxRecurringNameLen {
		return fmt.Errorf("directory: name must be 1..%d bytes", maxRecurringNameLen)
	}
	if len(r.To)+len(r.Cc)+len(r.Bcc) == 0 {
		return errors.New("directory: at least one recipient is required")
	}
	return validateRecurringRuleContent(r)
}

func validateRecurringRuleContent(r RecurringMailRule) error {
	if strings.TrimSpace(r.SubjectTemplate) == "" || len(r.SubjectTemplate) > maxRecurringSubjectLen {
		return fmt.Errorf("directory: subject_template must be 1..%d bytes", maxRecurringSubjectLen)
	}
	if len(r.BodyTemplate) > maxRecurringBodyLen {
		return fmt.Errorf("directory: body_template exceeds %d bytes", maxRecurringBodyLen)
	}
	if r.ApprovalLeadMinutes < 0 || r.ApprovalLeadMinutes > MaxRecurringApprovalLeadMin {
		return fmt.Errorf("directory: approval_lead_minutes must be 0..%d", MaxRecurringApprovalLeadMin)
	}
	if r.ApprovalTimeoutMinutes < MinRecurringApprovalTimeoutMin || r.ApprovalTimeoutMinutes > MaxRecurringApprovalTimeoutMin {
		return fmt.Errorf("directory: approval_timeout_minutes must be %d..%d", MinRecurringApprovalTimeoutMin, MaxRecurringApprovalTimeoutMin)
	}
	return nil
}

func randomRecurringID() (string, error) {
	var buf [12]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return "rr-" + hex.EncodeToString(buf[:]), nil
}

func marshalRecurringList(list []string) string {
	if list == nil {
		list = []string{}
	}
	raw, err := json.Marshal(list)
	if err != nil {
		return "[]"
	}
	return string(raw)
}

func unmarshalRecurringList(raw string) []string {
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return []string{}
	}
	if out == nil {
		return []string{}
	}
	return out
}

const recurringRuleSelectCols = `id, user_id, user_email, from_addr, mailbox_path, name,
	to_json, cc_json, bcc_json, subject_template, body_template, is_html, save_sent_copy,
	schedule_kind, cron_expr, timezone, starts_at, ends_at, max_occurrences, occurrence_count,
	require_approval, approval_lead_minutes, approval_timeout_minutes, status, next_run_at,
	next_trigger_at, last_run_at, last_status, last_error, claimed_by, claimed_at, created_at, updated_at`

func scanRecurringRule(sc rowScanner) (RecurringMailRule, error) {
	var r RecurringMailRule
	var toJ, ccJ, bccJ string
	var isHTML, saveSent, reqAppr int
	err := sc.Scan(
		&r.ID, &r.UserID, &r.UserEmail, &r.FromAddr, &r.MailboxPath, &r.Name,
		&toJ, &ccJ, &bccJ, &r.SubjectTemplate, &r.BodyTemplate, &isHTML, &saveSent,
		&r.ScheduleKind, &r.CronExpr, &r.Timezone, &r.StartsAt, &r.EndsAt, &r.MaxOccurrences, &r.OccurrenceCount,
		&reqAppr, &r.ApprovalLeadMinutes, &r.ApprovalTimeoutMinutes, &r.Status, &r.NextRunAt,
		&r.NextTriggerAt, &r.LastRunAt, &r.LastStatus, &r.LastError, &r.ClaimedBy, &r.ClaimedAt, &r.CreatedAt, &r.UpdatedAt,
	)
	if err != nil {
		return RecurringMailRule{}, err
	}
	r.To = unmarshalRecurringList(toJ)
	r.Cc = unmarshalRecurringList(ccJ)
	r.Bcc = unmarshalRecurringList(bccJ)
	r.IsHTML = isHTML != 0
	r.SaveSentCopy = saveSent != 0
	r.RequireApproval = reqAppr != 0
	return r, nil
}

// CreateRecurringMailRule inserts a new user-owned recurring email rule.
func (d *SQLDirectory) CreateRecurringMailRule(r RecurringMailRule) (RecurringMailRule, error) {
	if r.ApprovalTimeoutMinutes == 0 {
		r.ApprovalTimeoutMinutes = DefaultRecurringApprovalTimeoutMin
	}
	if err := validateRecurringRule(r); err != nil {
		return RecurringMailRule{}, err
	}
	userEmail := strings.ToLower(strings.TrimSpace(r.UserEmail))
	userID, found, err := d.lookupUserID(userEmail)
	if err != nil {
		return RecurringMailRule{}, err
	}
	if !found {
		return RecurringMailRule{}, sql.ErrNoRows
	}
	if r.ID == "" {
		r.ID, err = randomRecurringID()
		if err != nil {
			return RecurringMailRule{}, err
		}
	}
	now := time.Now().Unix()
	if r.Status == "" {
		r.Status = RecurringRuleActive
	}
	r.UserID, r.UserEmail, r.CreatedAt, r.UpdatedAt = userID, userEmail, now, now
	r.FromAddr = strings.ToLower(strings.TrimSpace(r.FromAddr))
	_, err = d.db.Exec(
		`INSERT INTO recurring_mail_rules (`+recurringRuleSelectCols+`)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, '', '', '', 0, ?, ?)`,
		r.ID, r.UserID, r.UserEmail, r.FromAddr, strings.TrimSpace(r.MailboxPath), strings.TrimSpace(r.Name),
		marshalRecurringList(r.To), marshalRecurringList(r.Cc), marshalRecurringList(r.Bcc),
		r.SubjectTemplate, r.BodyTemplate, boolToInt(r.IsHTML), boolToInt(r.SaveSentCopy),
		r.ScheduleKind, r.CronExpr, r.Timezone, r.StartsAt, r.EndsAt, r.MaxOccurrences, r.OccurrenceCount,
		boolToInt(r.RequireApproval), r.ApprovalLeadMinutes, r.ApprovalTimeoutMinutes, r.Status, r.NextRunAt,
		r.NextTriggerAt, r.CreatedAt, r.UpdatedAt,
	)
	if err != nil {
		return RecurringMailRule{}, err
	}
	return r, nil
}

// UpdateRecurringMailRule updates a rule owned by userEmail and refreshes scheduling timestamps.
func (d *SQLDirectory) UpdateRecurringMailRule(r RecurringMailRule) (RecurringMailRule, error) {
	if err := validateRecurringRule(r); err != nil {
		return RecurringMailRule{}, err
	}
	now := time.Now().Unix()
	userEmail := strings.ToLower(strings.TrimSpace(r.UserEmail))
	res, err := d.db.Exec(
		`UPDATE recurring_mail_rules
		    SET from_addr = ?, mailbox_path = ?, name = ?, to_json = ?, cc_json = ?, bcc_json = ?,
		        subject_template = ?, body_template = ?, is_html = ?, save_sent_copy = ?,
		        schedule_kind = ?, cron_expr = ?, timezone = ?, starts_at = ?, ends_at = ?,
		        max_occurrences = ?, require_approval = ?, approval_lead_minutes = ?,
		        approval_timeout_minutes = ?, status = ?, next_run_at = ?, next_trigger_at = ?,
		        claimed_by = '', claimed_at = 0, updated_at = ?
		  WHERE id = ? AND user_email = ?`,
		strings.ToLower(strings.TrimSpace(r.FromAddr)), strings.TrimSpace(r.MailboxPath), strings.TrimSpace(r.Name),
		marshalRecurringList(r.To), marshalRecurringList(r.Cc), marshalRecurringList(r.Bcc),
		r.SubjectTemplate, r.BodyTemplate, boolToInt(r.IsHTML), boolToInt(r.SaveSentCopy),
		r.ScheduleKind, r.CronExpr, r.Timezone, r.StartsAt, r.EndsAt,
		r.MaxOccurrences, boolToInt(r.RequireApproval), r.ApprovalLeadMinutes,
		r.ApprovalTimeoutMinutes, r.Status, r.NextRunAt, r.NextTriggerAt, now, r.ID, userEmail,
	)
	if err != nil {
		return RecurringMailRule{}, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return RecurringMailRule{}, err
	}
	if n == 0 {
		return RecurringMailRule{}, ErrRecurringRuleNotFound
	}
	got, found, err := d.GetRecurringMailRuleForUser(r.ID, userEmail)
	if err != nil {
		return RecurringMailRule{}, err
	}
	if !found {
		return RecurringMailRule{}, ErrRecurringRuleNotFound
	}
	return got, nil
}

// DeleteRecurringMailRule removes a user-owned recurring mail rule and cascades its runs.
func (d *SQLDirectory) DeleteRecurringMailRule(id, userEmail string) error {
	res, err := d.db.Exec(
		`DELETE FROM recurring_mail_rules WHERE id = ? AND user_email = ?`,
		id, strings.ToLower(strings.TrimSpace(userEmail)),
	)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrRecurringRuleNotFound
	}
	return nil
}

// SetRecurringMailRuleStatus updates status and next run/trigger timestamps on pause/resume.
func (d *SQLDirectory) SetRecurringMailRuleStatus(id, userEmail, status string, nextRunAt, nextTriggerAt int64) (RecurringMailRule, error) {
	now := time.Now().Unix()
	email := strings.ToLower(strings.TrimSpace(userEmail))
	res, err := d.db.Exec(
		`UPDATE recurring_mail_rules
		    SET status = ?, next_run_at = ?, next_trigger_at = ?, claimed_by = '', claimed_at = 0, updated_at = ?
		  WHERE id = ? AND user_email = ?`,
		status, nextRunAt, nextTriggerAt, now, id, email,
	)
	if err != nil {
		return RecurringMailRule{}, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return RecurringMailRule{}, err
	}
	if n == 0 {
		return RecurringMailRule{}, ErrRecurringRuleNotFound
	}
	got, found, err := d.GetRecurringMailRuleForUser(id, email)
	if err != nil {
		return RecurringMailRule{}, err
	}
	if !found {
		return RecurringMailRule{}, ErrRecurringRuleNotFound
	}
	return got, nil
}

// GetRecurringMailRuleForUser fetches one recurring rule scoped to userEmail.
func (d *SQLDirectory) GetRecurringMailRuleForUser(id, userEmail string) (RecurringMailRule, bool, error) {
	row := d.db.QueryRow(
		`SELECT `+recurringRuleSelectCols+` FROM recurring_mail_rules WHERE id = ? AND user_email = ?`,
		id, strings.ToLower(strings.TrimSpace(userEmail)),
	)
	r, err := scanRecurringRule(row)
	if errors.Is(err, sql.ErrNoRows) {
		return RecurringMailRule{}, false, nil
	}
	if err != nil {
		return RecurringMailRule{}, false, err
	}
	return r, true, nil
}

// ListRecurringMailRulesForUser returns all recurring rules owned by userEmail.
func (d *SQLDirectory) ListRecurringMailRulesForUser(userEmail string, limit int) ([]RecurringMailRule, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := d.db.Query(
		`SELECT `+recurringRuleSelectCols+` FROM recurring_mail_rules
		  WHERE user_email = ? ORDER BY created_at DESC LIMIT ?`,
		strings.ToLower(strings.TrimSpace(userEmail)), limit,
	)
	if err != nil {
		return nil, err
	}
	return collectRecurringRules(rows)
}

// CountRecurringMailRulesForUser returns total non-completed rules owned by userEmail.
func (d *SQLDirectory) CountRecurringMailRulesForUser(userEmail string) (int, error) {
	var n int
	err := d.db.QueryRow(
		`SELECT COUNT(*) FROM recurring_mail_rules WHERE user_email = ? AND status <> ?`,
		strings.ToLower(strings.TrimSpace(userEmail)), RecurringRuleCompleted,
	).Scan(&n)
	return n, err
}

// AdminListRecurringMailRules returns recurring rules across users for operator inspection.
func (d *SQLDirectory) AdminListRecurringMailRules(userFilter, status string, limit int) ([]RecurringMailRule, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	var conds []string
	var args []any
	if u := strings.ToLower(strings.TrimSpace(userFilter)); u != "" {
		conds = append(conds, "user_email = ?")
		args = append(args, u)
	}
	if st := strings.ToLower(strings.TrimSpace(status)); st != "" {
		conds = append(conds, "status = ?")
		args = append(args, st)
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	args = append(args, limit)
	rows, err := d.db.Query(
		`SELECT `+recurringRuleSelectCols+` FROM recurring_mail_rules`+where+` ORDER BY updated_at DESC LIMIT ?`,
		args...,
	)
	if err != nil {
		return nil, err
	}
	return collectRecurringRules(rows)
}

func collectRecurringRules(rows *sql.Rows) ([]RecurringMailRule, error) {
	out := make([]RecurringMailRule, 0)
	for rows.Next() {
		r, err := scanRecurringRule(rows)
		if err != nil {
			closeErr := rows.Close()
			if closeErr != nil {
				return nil, fmt.Errorf("%w (close: %v)", err, closeErr)
			}
			return nil, err
		}
		out = append(out, r)
	}
	err := rows.Err()
	if closeErr := rows.Close(); closeErr != nil && err == nil {
		err = closeErr
	}
	return out, err
}

// ClaimDueRecurringMailRule atomically claims one due active rule using FOR UPDATE SKIP LOCKED.
func (d *SQLDirectory) ClaimDueRecurringMailRule(workerID string, nowUnix, staleBefore int64) (rule RecurringMailRule, found bool, err error) {
	tx, err := d.db.Begin()
	if err != nil {
		return RecurringMailRule{}, false, err
	}
	defer rollbackTx(tx, &err)
	row := tx.QueryRow(
		`SELECT `+recurringRuleSelectCols+` FROM recurring_mail_rules
		  WHERE status = ? AND next_trigger_at > 0 AND next_trigger_at <= ?
		    AND (claimed_at = 0 OR claimed_at < ?)
		  ORDER BY next_trigger_at ASC LIMIT 1 FOR UPDATE SKIP LOCKED`,
		RecurringRuleActive, nowUnix, staleBefore,
	)
	r, err := scanRecurringRule(row)
	if errors.Is(err, sql.ErrNoRows) {
		return RecurringMailRule{}, false, nil
	}
	if err != nil {
		return RecurringMailRule{}, false, err
	}
	if _, err := tx.Exec(
		`UPDATE recurring_mail_rules SET claimed_by = ?, claimed_at = ?, updated_at = ? WHERE id = ?`,
		workerID, nowUnix, nowUnix, r.ID,
	); err != nil {
		return RecurringMailRule{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return RecurringMailRule{}, false, err
	}
	r.ClaimedBy = workerID
	r.ClaimedAt = nowUnix
	return r, true, nil
}

// RecordRecurringMailRunAndAdvance persists a run row and updates its parent rule in one transaction.
func (d *SQLDirectory) RecordRecurringMailRunAndAdvance(run RecurringMailRun, adv RecurringAdvanceUpdate) (saved RecurringMailRun, err error) {
	now := time.Now().Unix()
	tx, err := d.db.Begin()
	if err != nil {
		return RecurringMailRun{}, err
	}
	defer rollbackTx(tx, &err)
	res, err := tx.Exec(
		`INSERT INTO recurring_mail_runs (
		   rule_id, user_id, user_email, run_number, scheduled_for, status, draft_uid,
		   rendered_subject, rendered_body, approval_expires_at, executed_at, error_msg, created_at, updated_at
		 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		run.RuleID, run.UserID, strings.ToLower(strings.TrimSpace(run.UserEmail)),
		run.RunNumber, run.ScheduledFor, run.Status, run.DraftUID,
		truncateRunes(run.RenderedSubject, maxRecurringSubjectLen), run.RenderedBody,
		run.ApprovalExpiresAt, run.ExecutedAt, truncateRunes(run.ErrorMsg, maxRecurringErrLen), now, now,
	)
	if err != nil {
		return RecurringMailRun{}, err
	}
	runID, err := res.LastInsertId()
	if err != nil {
		return RecurringMailRun{}, err
	}
	if _, err := tx.Exec(
		`UPDATE recurring_mail_rules
		    SET occurrence_count = ?, next_run_at = ?, next_trigger_at = ?,
		        last_run_at = ?, last_status = ?, last_error = ?, status = ?,
		        claimed_by = '', claimed_at = 0, updated_at = ?
		  WHERE id = ?`,
		adv.OccurrenceCount, adv.NextRunAt, adv.NextTriggerAt,
		adv.LastRunAt, adv.LastStatus, truncateRunes(adv.LastError, maxRecurringErrLen),
		adv.Status, now, adv.RuleID,
	); err != nil {
		return RecurringMailRun{}, err
	}
	if err := tx.Commit(); err != nil {
		return RecurringMailRun{}, err
	}
	run.ID, run.CreatedAt, run.UpdatedAt = runID, now, now
	return run, nil
}

const recurringRunSelectCols = `id, rule_id, user_id, user_email, run_number, scheduled_for,
	status, draft_uid, rendered_subject, rendered_body, approval_expires_at, executed_at, error_msg, created_at, updated_at`

func scanRecurringRun(sc rowScanner) (RecurringMailRun, error) {
	var run RecurringMailRun
	err := sc.Scan(
		&run.ID, &run.RuleID, &run.UserID, &run.UserEmail, &run.RunNumber, &run.ScheduledFor,
		&run.Status, &run.DraftUID, &run.RenderedSubject, &run.RenderedBody, &run.ApprovalExpiresAt,
		&run.ExecutedAt, &run.ErrorMsg, &run.CreatedAt, &run.UpdatedAt,
	)
	return run, err
}

// ListRecurringMailRunsForUser returns run history for userEmail, optionally filtered by ruleID and status.
func (d *SQLDirectory) ListRecurringMailRunsForUser(userEmail, ruleID, status string, limit int) ([]RecurringMailRun, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	conds := []string{"user_email = ?"}
	args := []any{strings.ToLower(strings.TrimSpace(userEmail))}
	if rid := strings.TrimSpace(ruleID); rid != "" {
		conds = append(conds, "rule_id = ?")
		args = append(args, rid)
	}
	if st := strings.TrimSpace(status); st != "" {
		conds = append(conds, "status = ?")
		args = append(args, st)
	}
	args = append(args, limit)
	rows, err := d.db.Query(
		// #nosec G202 -- recurringRunSelectCols and conds are static literals; values are parameterized
		`SELECT `+recurringRunSelectCols+` FROM recurring_mail_runs WHERE `+strings.Join(conds, " AND ")+` ORDER BY created_at DESC, id DESC LIMIT ?`,
		args...,
	)
	if err != nil {
		return nil, err
	}
	return collectRecurringRuns(rows)
}

func collectRecurringRuns(rows *sql.Rows) ([]RecurringMailRun, error) {
	out := make([]RecurringMailRun, 0)
	for rows.Next() {
		r, err := scanRecurringRun(rows)
		if err != nil {
			closeErr := rows.Close()
			if closeErr != nil {
				return nil, fmt.Errorf("%w (close: %v)", err, closeErr)
			}
			return nil, err
		}
		out = append(out, r)
	}
	err := rows.Err()
	if closeErr := rows.Close(); closeErr != nil && err == nil {
		err = closeErr
	}
	return out, err
}

// GetRecurringMailRunForUser loads one recurring mail run scoped to userEmail.
func (d *SQLDirectory) GetRecurringMailRunForUser(id int64, userEmail string) (RecurringMailRun, bool, error) {
	row := d.db.QueryRow(
		`SELECT `+recurringRunSelectCols+` FROM recurring_mail_runs WHERE id = ? AND user_email = ?`,
		id, strings.ToLower(strings.TrimSpace(userEmail)),
	)
	r, err := scanRecurringRun(row)
	if errors.Is(err, sql.ErrNoRows) {
		return RecurringMailRun{}, false, nil
	}
	if err != nil {
		return RecurringMailRun{}, false, err
	}
	return r, true, nil
}

// TransitionRecurringMailRun atomically transitions an awaiting_approval run to targetStatus.
func (d *SQLDirectory) TransitionRecurringMailRun(id int64, userEmail, expectedStatus, targetStatus, errMsg string, executedAt int64) (bool, error) {
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`UPDATE recurring_mail_runs
		    SET status = ?, error_msg = ?, executed_at = ?, updated_at = ?
		  WHERE id = ? AND user_email = ? AND status = ?`,
		targetStatus, truncateRunes(errMsg, maxRecurringErrLen), executedAt, now,
		id, strings.ToLower(strings.TrimSpace(userEmail)), expectedStatus,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ExpireAwaitingRecurringMailRuns marks overdue awaiting_approval runs expired (fail-closed).
func (d *SQLDirectory) ExpireAwaitingRecurringMailRuns(nowUnix int64) ([]RecurringMailRun, error) {
	rows, err := d.db.Query(
		`SELECT `+recurringRunSelectCols+` FROM recurring_mail_runs
		  WHERE status = ? AND approval_expires_at > 0 AND approval_expires_at <= ? LIMIT 200`,
		RecurringRunAwaiting, nowUnix,
	)
	if err != nil {
		return nil, err
	}
	due, err := collectRecurringRuns(rows)
	if err != nil || len(due) == 0 {
		return nil, err
	}
	var expired []RecurringMailRun
	for i := range due {
		ok, tErr := d.TransitionRecurringMailRun(due[i].ID, due[i].UserEmail, RecurringRunAwaiting, RecurringRunExpired, "approval expired", nowUnix)
		if tErr != nil {
			return expired, tErr
		}
		if ok {
			due[i].Status = RecurringRunExpired
			expired = append(expired, due[i])
		}
	}
	return expired, nil
}

// PruneOldRecurringMailRuns deletes terminal run history older than olderThanUnix.
func (d *SQLDirectory) PruneOldRecurringMailRuns(olderThanUnix int64) (int64, error) {
	res, err := d.db.Exec(
		`DELETE FROM recurring_mail_runs WHERE status <> ? AND created_at < ?`,
		RecurringRunAwaiting, olderThanUnix,
	)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
