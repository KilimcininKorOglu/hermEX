package directory

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Moderation queue statuses. Transitions are atomic via DecideModeration.
const (
	ModStatusPending  = "pending"
	ModStatusApproved = "approved"
	ModStatusRejected = "rejected"
	ModStatusExpired  = "expired"
)

// ModerationEntry holds metadata for one message held pending moderator approval.
type ModerationEntry struct {
	RuleID      int64               `json:"rule_id"`
	RuleName    string              `json:"rule_name"`
	ScopeType   string              `json:"scope_type"`
	ScopeID     int64               `json:"scope_id"`
	DomainID    int64               `json:"domain_id"`
	OrgID       int64               `json:"org_id"`
	Direction   string              `json:"direction"`
	AuthUser    string              `json:"auth_user"`
	MailFrom    string              `json:"mail_from"`
	Recipients  []string            `json:"recipients"`
	Subject     string              `json:"subject"`
	Moderators  []string            `json:"moderators"`
	AddHeaders  []HeaderOp          `json:"add_headers,omitempty"`
	Disclaimers []AppliedDisclaimer `json:"disclaimers,omitempty"`
	CreatedAt   int64               `json:"created_at"`
	ExpiresAt   int64               `json:"expires_at"`
}

// ModerationRecord is a persisted ModerationEntry with its ID and decision metadata.
type ModerationRecord struct {
	ID int64 `json:"id"`
	ModerationEntry
	Status         string `json:"status"`
	DecisionBy     string `json:"decision_by,omitempty"`
	DecisionReason string `json:"decision_reason,omitempty"`
	DecidedAt      int64  `json:"decided_at,omitempty"`
}

// ModerationSettings stores deployment-wide moderation expiry policy.
type ModerationSettings struct {
	DefaultExpireHours int `json:"default_expire_hours"`
}

const moderationSep = "\n"

// EnqueueModeration inserts a new pending moderation record and returns its ID.
func (d *SQLDirectory) EnqueueModeration(e ModerationEntry) (int64, error) {
	hdrJSON, err := json.Marshal(e.AddHeaders)
	if err != nil {
		return 0, err
	}
	discJSON, err := json.Marshal(e.Disclaimers)
	if err != nil {
		return 0, err
	}
	res, err := d.db.Exec(
		`INSERT INTO moderation_queue
		   (rule_id, rule_name, scope_type, scope_id, domain_id, org_id, direction,
		    auth_user, mail_from, rcpt_to, subject, moderators, headers_json,
		    disclaimers_json, status, created_at, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)`,
		e.RuleID, capString(e.RuleName, 128), e.ScopeType, e.ScopeID,
		e.DomainID, e.OrgID, e.Direction, capString(e.AuthUser, 320),
		capString(e.MailFrom, 320), strings.Join(e.Recipients, moderationSep),
		capString(e.Subject, 255), strings.Join(e.Moderators, moderationSep),
		string(hdrJSON), string(discJSON), e.CreatedAt, e.ExpiresAt)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetModeration fetches one moderation queue record by ID.
func (d *SQLDirectory) GetModeration(id int64) (ModerationRecord, bool, error) {
	row := d.db.QueryRow(
		`SELECT id, rule_id, rule_name, scope_type, scope_id, domain_id, org_id,
		        direction, auth_user, mail_from, rcpt_to, subject, moderators,
		        headers_json, disclaimers_json, status, decision_by, decision_reason,
		        created_at, expires_at, decided_at
		   FROM moderation_queue WHERE id = ?`, id)
	rec, err := scanModerationRecord(row)
	if errors.Is(err, sql.ErrNoRows) {
		return ModerationRecord{}, false, nil
	}
	if err != nil {
		return ModerationRecord{}, false, err
	}
	return rec, true, nil
}

// ListModeration lists moderation queue records filtered optionally by status and
// scoped by all / orgIDs / domainIDs.
func (d *SQLDirectory) ListModeration(status string, all bool, orgIDs, domainIDs []int64, limit int) (out []ModerationRecord, err error) {
	if limit <= 0 {
		limit = 200
	}
	where, args := buildModerationWhere(status, all, orgIDs, domainIDs)
	if where == "NONE" {
		return nil, nil
	}
	// #nosec G202 -- static SQL clause assembly; values are parameterized
	q := `SELECT id, rule_id, rule_name, scope_type, scope_id, domain_id, org_id,
	             direction, auth_user, mail_from, rcpt_to, subject, moderators,
	             headers_json, disclaimers_json, status, decision_by, decision_reason,
	             created_at, expires_at, decided_at
	        FROM moderation_queue` + where + ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		rec, scanErr := scanModerationRecord(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func buildModerationWhere(status string, all bool, orgIDs, domainIDs []int64) (string, []any) {
	var conds []string
	var args []any
	status = strings.ToLower(strings.TrimSpace(status))
	if status != "" {
		conds = append(conds, "status = ?")
		args = append(args, status)
	}
	if !all {
		sc, sArgs := buildModerationScopeFilter(orgIDs, domainIDs)
		if sc == "" {
			return "NONE", nil
		}
		conds = append(conds, sc)
		args = append(args, sArgs...)
	}
	if len(conds) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

func buildModerationScopeFilter(orgIDs, domainIDs []int64) (string, []any) {
	var parts []string
	var args []any
	if len(orgIDs) > 0 {
		ph, pArgs := intPlaceholders(orgIDs)
		parts = append(parts, "org_id IN ("+ph+")")
		args = append(args, pArgs...)
	}
	if len(domainIDs) > 0 {
		ph, pArgs := intPlaceholders(domainIDs)
		parts = append(parts, "domain_id IN ("+ph+")")
		args = append(args, pArgs...)
	}
	if len(parts) == 0 {
		return "", nil
	}
	return "(" + strings.Join(parts, " OR ") + ")", args
}

// DecideModeration atomically transitions a moderation record from expectedStatus
// to newStatus, preventing concurrent double-approve or approve/expire races.
func (d *SQLDirectory) DecideModeration(id int64, expectedStatus, newStatus, actor, reason string, decidedAt int64) (bool, error) {
	if !validModerationStatus(newStatus) || !validModerationStatus(expectedStatus) {
		return false, fmt.Errorf("directory: invalid moderation status transition %q -> %q", expectedStatus, newStatus)
	}
	res, err := d.db.Exec(
		`UPDATE moderation_queue
		    SET status = ?, decision_by = ?, decision_reason = ?, decided_at = ?
		  WHERE id = ? AND status = ?`,
		newStatus, capString(actor, 320), capString(reason, 512), decidedAt, id, expectedStatus)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func validModerationStatus(s string) bool {
	switch s {
	case ModStatusPending, ModStatusApproved, ModStatusRejected, ModStatusExpired:
		return true
	}
	return false
}

// ListExpiredModeration returns pending moderation records whose expires_at <= now.
func (d *SQLDirectory) ListExpiredModeration(now int64, limit int) (out []ModerationRecord, err error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := d.db.Query(
		`SELECT id, rule_id, rule_name, scope_type, scope_id, domain_id, org_id,
		        direction, auth_user, mail_from, rcpt_to, subject, moderators,
		        headers_json, disclaimers_json, status, decision_by, decision_reason,
		        created_at, expires_at, decided_at
		   FROM moderation_queue
		  WHERE status = 'pending' AND expires_at > 0 AND expires_at <= ?
		  ORDER BY expires_at ASC LIMIT ?`, now, limit)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		rec, scanErr := scanModerationRecord(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// GetModerationSettings returns the global default moderation expiry settings.
func (d *SQLDirectory) GetModerationSettings() (ModerationSettings, bool, error) {
	var s ModerationSettings
	err := d.db.QueryRow(`SELECT default_expire_hours FROM moderation_settings WHERE id = 1`).Scan(&s.DefaultExpireHours)
	if errors.Is(err, sql.ErrNoRows) {
		return ModerationSettings{DefaultExpireHours: 48}, false, nil
	}
	if err != nil {
		return ModerationSettings{}, false, err
	}
	return s, true, nil
}

// SetModerationSettings validates and updates the default moderation expiry settings.
func (d *SQLDirectory) SetModerationSettings(s ModerationSettings) error {
	if s.DefaultExpireHours < 0 || s.DefaultExpireHours > maxRuleExpireHour {
		return fmt.Errorf("directory: default_expire_hours must be between 0 and %d", maxRuleExpireHour)
	}
	res, err := d.db.Exec(
		`INSERT INTO moderation_settings (id, default_expire_hours, updated_at)
		 VALUES (1, ?, ?)
		 ON DUPLICATE KEY UPDATE default_expire_hours = VALUES(default_expire_hours), updated_at = VALUES(updated_at)`,
		s.DefaultExpireHours, time.Now().Unix())
	if err != nil {
		return err
	}
	return checkExecResult(res)
}

func checkExecResult(res sql.Result) error {
	if res == nil {
		return errors.New("directory: missing SQL result")
	}
	return nil
}

// SaveModerationPayload stores the held raw RFC 5322 message bytes in MariaDB.
func (d *SQLDirectory) SaveModerationPayload(id int64, body []byte, createdAt int64) error {
	if id <= 0 {
		return errors.New("directory: moderation payload requires positive id")
	}
	res, err := d.db.Exec(
		`INSERT INTO moderation_payloads (moderation_id, body, created_at)
		 VALUES (?, ?, ?)
		 ON DUPLICATE KEY UPDATE body = VALUES(body), created_at = VALUES(created_at)`,
		id, body, createdAt)
	if err != nil {
		return err
	}
	return checkExecResult(res)
}

// GetModerationPayload loads held moderation message bytes from MariaDB.
func (d *SQLDirectory) GetModerationPayload(id int64) ([]byte, bool, error) {
	if id <= 0 {
		return nil, false, nil
	}
	var body []byte
	err := d.db.QueryRow(`SELECT body FROM moderation_payloads WHERE moderation_id = ?`, id).Scan(&body)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return body, true, nil
}

// DeleteModerationPayload removes the stored raw bytes for moderation record id.
func (d *SQLDirectory) DeleteModerationPayload(id int64) error {
	if id <= 0 {
		return nil
	}
	_, err := d.db.Exec(`DELETE FROM moderation_payloads WHERE moderation_id = ?`, id)
	return err
}

func scanModerationRecord(s rowScanner) (ModerationRecord, error) {
	var rec ModerationRecord
	var rcptRaw, modRaw, hdrRaw, discRaw string
	err := s.Scan(
		&rec.ID, &rec.RuleID, &rec.RuleName, &rec.ScopeType, &rec.ScopeID,
		&rec.DomainID, &rec.OrgID, &rec.Direction, &rec.AuthUser,
		&rec.MailFrom, &rcptRaw, &rec.Subject, &modRaw, &hdrRaw, &discRaw,
		&rec.Status, &rec.DecisionBy, &rec.DecisionReason,
		&rec.CreatedAt, &rec.ExpiresAt, &rec.DecidedAt,
	)
	if err != nil {
		return ModerationRecord{}, err
	}
	if rcptRaw != "" {
		rec.Recipients = strings.Split(rcptRaw, moderationSep)
	}
	if modRaw != "" {
		rec.Moderators = strings.Split(modRaw, moderationSep)
	}
	if err := unmarshalModerationJSON(rec.ID, hdrRaw, "headers", &rec.AddHeaders); err != nil {
		return ModerationRecord{}, err
	}
	if err := unmarshalModerationJSON(rec.ID, discRaw, "disclaimers", &rec.Disclaimers); err != nil {
		return ModerationRecord{}, err
	}
	return rec, nil
}

func unmarshalModerationJSON(id int64, raw, field string, dst any) error {
	if raw == "" || raw == "null" {
		return nil
	}
	if err := json.Unmarshal([]byte(raw), dst); err != nil {
		return fmt.Errorf("directory: moderation %d %s: %w", id, field, err)
	}
	return nil
}
