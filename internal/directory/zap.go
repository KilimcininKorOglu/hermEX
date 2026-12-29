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

const (
	// ZAP remediation actions.
	ZAPActionQuarantine = "quarantine"
	ZAPActionSoftDelete = "soft_delete"
	ZAPActionMoveToJunk = "move_to_junk"

	// ZAP target scopes.
	ZAPScopeAll     = "all"
	ZAPScopeOrg     = "org"
	ZAPScopeDomain  = "domain"
	ZAPScopeMailbox = "mailbox"

	// ZAP trigger origins.
	ZAPTriggerManual         = "manual"
	ZAPTriggerPhishingReport = "phishing_report"
	ZAPTriggerClamAVUpdate   = "clamav_update"
	ZAPTriggerClamAVManual   = "clamav_manual"

	// ZAP job statuses.
	ZAPJobStatusRunning         = "running"
	ZAPJobStatusCompleted       = "completed"
	ZAPJobStatusPartial         = "partial"
	ZAPJobStatusFailed          = "failed"
	ZAPJobStatusRolledBack      = "rolled_back"
	ZAPJobStatusPartialRollback = "partial_rollback"

	// ZAP item statuses.
	ZAPItemStatusMatched    = "matched"
	ZAPItemStatusPurged     = "purged"
	ZAPItemStatusFailed     = "failed"
	ZAPItemStatusRolledBack = "rolled_back"

	// ZAP bounds and defaults.
	DefaultZAPLookbackHours       = 48
	MinZAPLookbackHours           = 1
	MaxZAPLookbackHours           = 720
	DefaultZAPPollIntervalSeconds = 300
	MinZAPPollIntervalSeconds     = 30
	MaxZAPPollIntervalSeconds     = 86400
	defaultZAPJobLimit            = 100
	maxZAPJobLimit                = 500
)

// ErrInvalidZAPSettings reports invalid global ZAP configuration values.
var ErrInvalidZAPSettings = errors.New("directory: invalid ZAP settings")

// ErrInvalidZAPRequest reports invalid ZAP criteria, action, or scope parameters.
var ErrInvalidZAPRequest = errors.New("directory: invalid ZAP request")

// ZAPSettings stores live-editable ZAP configuration and ClamAV baseline state.
type ZAPSettings struct {
	Enabled             bool   `json:"enabled"`
	AutoClamAVEnabled   bool   `json:"auto_clamav_enabled"`
	DefaultAction       string `json:"default_action"`
	LookbackHours       int    `json:"lookback_hours"`
	PollIntervalSeconds int    `json:"poll_interval_seconds"`
	LastClamAVVersion   string `json:"last_clamav_version"`
	LastClamAVScanAt    int64  `json:"last_clamav_scan_at"`
	UpdatedAt           int64  `json:"updated_at"`
}

// ZAPCriteria defines post-delivery message matching predicates.
type ZAPCriteria struct {
	MessageIDs     []string `json:"message_ids,omitempty"`
	Senders        []string `json:"senders,omitempty"`
	URLs           []string `json:"urls,omitempty"`
	AttachmentSHA  []string `json:"attachment_sha256,omitempty"`
	MessageSHA256  []string `json:"message_sha256,omitempty"`
	UseClamAV      bool     `json:"use_clamav,omitempty"`
	LookbackHours  int      `json:"lookback_hours,omitempty"`
	IncludeDeleted bool     `json:"include_deleted,omitempty"`
}

// ZAPJob summarizes one ZAP scan/remediation execution.
type ZAPJob struct {
	ID              int64  `json:"id"`
	TriggerType     string `json:"trigger_type"`
	SourceReportID  int64  `json:"source_report_id,omitempty"`
	Action          string `json:"action"`
	DryRun          bool   `json:"dry_run"`
	ScopeType       string `json:"scope_type"`
	ScopeDomainID   int64  `json:"scope_domain_id,omitempty"`
	ScopeOrgID      int64  `json:"scope_org_id,omitempty"`
	ScopeMailbox    string `json:"scope_mailbox,omitempty"`
	CriteriaJSON    string `json:"criteria_json"`
	Reason          string `json:"reason"`
	Status          string `json:"status"`
	RequestedBy     string `json:"requested_by"`
	MailboxesScan   int    `json:"mailboxes_scanned"`
	MessagesScan    int    `json:"messages_scanned"`
	MessagesMatched int    `json:"messages_matched"`
	MessagesPurged  int    `json:"messages_purged"`
	MessagesFailed  int    `json:"messages_failed"`
	RolledBackCount int    `json:"rolled_back_count"`
	ErrorText       string `json:"error_text,omitempty"`
	StartedAt       int64  `json:"started_at"`
	FinishedAt      int64  `json:"finished_at"`
}

// ZAPJobItem tracks one matched or remediated mailbox message inside a ZAP job.
type ZAPJobItem struct {
	ID             int64  `json:"id"`
	JobID          int64  `json:"job_id"`
	Mailbox        string `json:"mailbox"`
	DomainID       int64  `json:"domain_id"`
	NodeID         int    `json:"node_id"`
	OrigFolderID   int64  `json:"orig_folder_id"`
	OrigFolderPath string `json:"orig_folder_path"`
	MessageID      int64  `json:"message_id"`
	NewMessageID   int64  `json:"new_message_id,omitempty"`
	QuarantineID   int64  `json:"quarantine_id,omitempty"`
	InternetMsgID  string `json:"internet_msg_id,omitempty"`
	Sender         string `json:"sender"`
	Subject        string `json:"subject"`
	MatchReason    string `json:"match_reason"`
	ActionTaken    string `json:"action_taken"`
	Status         string `json:"status"`
	ErrorText      string `json:"error_text,omitempty"`
	ProcessedAt    int64  `json:"processed_at"`
	RolledBackAt   int64  `json:"rolled_back_at,omitempty"`
	RolledBackBy   string `json:"rolled_back_by,omitempty"`
}

// ZAPJobFilter scopes and filters ZAP job listing queries.
type ZAPJobFilter struct {
	AllScopes bool
	DomainIDs []int64
	OrgIDs    []int64
	Status    string
	Limit     int
	Offset    int
}

// ValidZAPAction reports whether action is a supported ZAP remediation mode.
func ValidZAPAction(action string) bool {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case ZAPActionQuarantine, ZAPActionSoftDelete, ZAPActionMoveToJunk:
		return true
	default:
		return false
	}
}

// ValidZAPScope reports whether scope is a supported ZAP target scope.
func ValidZAPScope(scope string) bool {
	switch strings.ToLower(strings.TrimSpace(scope)) {
	case ZAPScopeAll, ZAPScopeOrg, ZAPScopeDomain, ZAPScopeMailbox:
		return true
	default:
		return false
	}
}

// HasPredicate reports whether c carries at least one match predicate or ClamAV scan.
func (c ZAPCriteria) HasPredicate() bool {
	return len(c.MessageIDs) > 0 || len(c.Senders) > 0 || len(c.URLs) > 0 ||
		len(c.AttachmentSHA) > 0 || len(c.MessageSHA256) > 0 || c.UseClamAV
}

// NormalizeZAPCriteria trims, lowercases, and deduplicates ZAP match criteria.
func NormalizeZAPCriteria(c ZAPCriteria) ZAPCriteria {
	c.MessageIDs = dedupeCleanSlice(c.MessageIDs, false)
	c.Senders = dedupeCleanSlice(c.Senders, true)
	c.URLs = dedupeCleanSlice(c.URLs, true)
	c.AttachmentSHA = dedupeCleanSlice(c.AttachmentSHA, true)
	c.MessageSHA256 = dedupeCleanSlice(c.MessageSHA256, true)
	if c.LookbackHours < 0 {
		c.LookbackHours = 0
	}
	if c.LookbackHours > MaxZAPLookbackHours {
		c.LookbackHours = MaxZAPLookbackHours
	}
	return c
}

func dedupeCleanSlice(in []string, lower bool) []string {
	var out []string
	for i := range in {
		v := strings.TrimSpace(in[i])
		if lower {
			v = strings.ToLower(v)
		}
		if v == "" || slices.Contains(out, v) {
			continue
		}
		out = append(out, v)
	}
	return out
}

// GetZAPSettings returns the live global ZAP settings or defaults when absent.
func (d *SQLDirectory) GetZAPSettings() (ZAPSettings, error) {
	out := ZAPSettings{
		Enabled:             true,
		AutoClamAVEnabled:   true,
		DefaultAction:       ZAPActionQuarantine,
		LookbackHours:       DefaultZAPLookbackHours,
		PollIntervalSeconds: DefaultZAPPollIntervalSeconds,
	}
	var en, auto int
	err := d.db.QueryRow(`SELECT enabled, auto_clamav_enabled, default_action, lookback_hours,
		poll_interval_seconds, last_clamav_version, last_clamav_scan_at, updated_at
		FROM zap_settings WHERE id = 1`).Scan(
		&en, &auto, &out.DefaultAction, &out.LookbackHours,
		&out.PollIntervalSeconds, &out.LastClamAVVersion, &out.LastClamAVScanAt, &out.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return ZAPSettings{}, err
	}
	out.Enabled = en != 0
	out.AutoClamAVEnabled = auto != 0
	if !ValidZAPAction(out.DefaultAction) {
		out.DefaultAction = ZAPActionQuarantine
	}
	return out, nil
}

// SetZAPSettings validates and saves operator-controlled ZAP settings without
// clobbering last_clamav_version or last_clamav_scan_at.
func (d *SQLDirectory) SetZAPSettings(s ZAPSettings) error {
	act := strings.ToLower(strings.TrimSpace(s.DefaultAction))
	if !ValidZAPAction(act) {
		return fmt.Errorf("%w: default_action %q must be quarantine, soft_delete, or move_to_junk", ErrInvalidZAPSettings, s.DefaultAction)
	}
	if s.LookbackHours < MinZAPLookbackHours || s.LookbackHours > MaxZAPLookbackHours {
		return fmt.Errorf("%w: lookback_hours must be between %d and %d", ErrInvalidZAPSettings, MinZAPLookbackHours, MaxZAPLookbackHours)
	}
	if s.PollIntervalSeconds < MinZAPPollIntervalSeconds || s.PollIntervalSeconds > MaxZAPPollIntervalSeconds {
		return fmt.Errorf("%w: poll_interval_seconds must be between %d and %d", ErrInvalidZAPSettings, MinZAPPollIntervalSeconds, MaxZAPPollIntervalSeconds)
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(`INSERT INTO zap_settings
		(id, enabled, auto_clamav_enabled, default_action, lookback_hours, poll_interval_seconds, updated_at)
		VALUES (1, ?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
		enabled = VALUES(enabled),
		auto_clamav_enabled = VALUES(auto_clamav_enabled),
		default_action = VALUES(default_action),
		lookback_hours = VALUES(lookback_hours),
		poll_interval_seconds = VALUES(poll_interval_seconds),
		updated_at = VALUES(updated_at)`,
		boolToInt(s.Enabled), boolToInt(s.AutoClamAVEnabled), act,
		s.LookbackHours, s.PollIntervalSeconds, now,
	)
	if err != nil {
		return err
	}
	return checkExecResult(res)
}

// UpdateZAPClamAVState records the latest observed ClamAV signature version and scan time.
func (d *SQLDirectory) UpdateZAPClamAVState(version string, scanAt int64) error {
	now := time.Now().Unix()
	res, err := d.db.Exec(`INSERT INTO zap_settings
		(id, enabled, auto_clamav_enabled, default_action, lookback_hours, poll_interval_seconds, last_clamav_version, last_clamav_scan_at, updated_at)
		VALUES (1, 1, 1, ?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
		last_clamav_version = VALUES(last_clamav_version),
		last_clamav_scan_at = CASE WHEN VALUES(last_clamav_scan_at) > 0 THEN VALUES(last_clamav_scan_at) ELSE last_clamav_scan_at END,
		updated_at = VALUES(updated_at)`,
		ZAPActionQuarantine, DefaultZAPLookbackHours, DefaultZAPPollIntervalSeconds,
		capString(strings.TrimSpace(version), 255), scanAt, now,
	)
	if err != nil {
		return err
	}
	return checkExecResult(res)
}

// CreateZAPJob inserts a running ZAP job row and returns its assigned ID.
func (d *SQLDirectory) CreateZAPJob(j ZAPJob) (int64, error) {
	j.Action = strings.ToLower(strings.TrimSpace(j.Action))
	j.ScopeType = strings.ToLower(strings.TrimSpace(j.ScopeType))
	if !ValidZAPAction(j.Action) || !ValidZAPScope(j.ScopeType) {
		return 0, fmt.Errorf("%w: invalid action %q or scope %q", ErrInvalidZAPRequest, j.Action, j.ScopeType)
	}
	if j.StartedAt <= 0 {
		j.StartedAt = time.Now().Unix()
	}
	if strings.TrimSpace(j.CriteriaJSON) == "" {
		j.CriteriaJSON = "{}"
	}
	if j.Status == "" {
		j.Status = ZAPJobStatusRunning
	}
	res, err := d.db.Exec(`INSERT INTO zap_jobs (
		trigger_type, source_report_id, action, dry_run, scope_type, scope_domain_id, scope_org_id,
		scope_mailbox, criteria_json, reason, status, requested_by, started_at
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		capString(j.TriggerType, 32), j.SourceReportID, j.Action, boolToInt(j.DryRun),
		j.ScopeType, j.ScopeDomainID, j.ScopeOrgID, capString(strings.ToLower(j.ScopeMailbox), 320),
		j.CriteriaJSON, capString(j.Reason, 512), capString(j.Status, 24),
		capString(j.RequestedBy, 320), j.StartedAt,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// FinishZAPJob updates summary counters, final status, and timestamp for a ZAP job.
func (d *SQLDirectory) FinishZAPJob(j ZAPJob) error {
	if j.FinishedAt <= 0 {
		j.FinishedAt = time.Now().Unix()
	}
	res, err := d.db.Exec(`UPDATE zap_jobs SET
		status = ?, mailboxes_scanned = ?, messages_scanned = ?, messages_matched = ?,
		messages_purged = ?, messages_failed = ?, error_text = ?, finished_at = ?
		WHERE id = ?`,
		capString(j.Status, 24), j.MailboxesScan, j.MessagesScan, j.MessagesMatched,
		j.MessagesPurged, j.MessagesFailed, capString(j.ErrorText, 1024), j.FinishedAt, j.ID,
	)
	if err != nil {
		return err
	}
	return checkExecResult(res)
}

// AddZAPJobItem records one matched or remediated mailbox message for jobID.
func (d *SQLDirectory) AddZAPJobItem(it ZAPJobItem) (int64, error) {
	if it.ProcessedAt <= 0 {
		it.ProcessedAt = time.Now().Unix()
	}
	res, err := d.db.Exec(`INSERT INTO zap_job_items (
		job_id, mailbox, domain_id, node_id, orig_folder_id, orig_folder_path,
		message_id, new_message_id, quarantine_id, internet_msg_id, sender, subject,
		match_reason, action_taken, status, error_text, processed_at
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		it.JobID, capString(strings.ToLower(it.Mailbox), 320), it.DomainID, it.NodeID,
		it.OrigFolderID, capString(it.OrigFolderPath, 255), it.MessageID, it.NewMessageID,
		it.QuarantineID, capString(it.InternetMsgID, 512), capString(it.Sender, 320),
		capString(it.Subject, 255), capString(it.MatchReason, 255), capString(it.ActionTaken, 24),
		capString(it.Status, 24), capString(it.ErrorText, 512), it.ProcessedAt,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetZAPJob loads one ZAP job by numeric ID.
func (d *SQLDirectory) GetZAPJob(id int64) (ZAPJob, bool, error) {
	if id <= 0 {
		return ZAPJob{}, false, nil
	}
	row := d.db.QueryRow(`SELECT id, trigger_type, source_report_id, action, dry_run, scope_type,
		scope_domain_id, scope_org_id, scope_mailbox, criteria_json, reason, status, requested_by,
		mailboxes_scanned, messages_scanned, messages_matched, messages_purged, messages_failed,
		rolled_back_count, error_text, started_at, finished_at
		FROM zap_jobs WHERE id = ?`, id)
	j, err := scanZAPJob(row)
	if errors.Is(err, sql.ErrNoRows) {
		return ZAPJob{}, false, nil
	}
	if err != nil {
		return ZAPJob{}, false, err
	}
	return j, true, nil
}

func scanZAPJob(s rowScanner) (ZAPJob, error) {
	var j ZAPJob
	var dry int
	err := s.Scan(
		&j.ID, &j.TriggerType, &j.SourceReportID, &j.Action, &dry, &j.ScopeType,
		&j.ScopeDomainID, &j.ScopeOrgID, &j.ScopeMailbox, &j.CriteriaJSON, &j.Reason, &j.Status, &j.RequestedBy,
		&j.MailboxesScan, &j.MessagesScan, &j.MessagesMatched, &j.MessagesPurged, &j.MessagesFailed,
		&j.RolledBackCount, &j.ErrorText, &j.StartedAt, &j.FinishedAt,
	)
	j.DryRun = dry != 0
	return j, err
}

func buildZAPJobWhere(f ZAPJobFilter) (string, []any, bool) {
	var clauses []string
	var args []any
	if !f.AllScopes {
		scopeParts, scopeArgs := buildZAPScopeClauses(f.DomainIDs, f.OrgIDs)
		if len(scopeParts) == 0 {
			return "", nil, true
		}
		clauses = append(clauses, "("+strings.Join(scopeParts, " OR ")+")")
		args = append(args, scopeArgs...)
	}
	if st := strings.ToLower(strings.TrimSpace(f.Status)); st != "" {
		clauses = append(clauses, "status = ?")
		args = append(args, st)
	}
	if len(clauses) == 0 {
		return "", args, false
	}
	return " WHERE " + strings.Join(clauses, " AND "), args, false
}

func buildZAPScopeClauses(domIDs, orgIDs []int64) ([]string, []any) {
	var parts []string
	var args []any
	if len(domIDs) > 0 {
		ph := make([]string, len(domIDs))
		for i := range domIDs {
			ph[i] = "?"
			args = append(args, domIDs[i])
		}
		parts = append(parts, "scope_domain_id IN ("+strings.Join(ph, ",")+")")
	}
	if len(orgIDs) > 0 {
		ph := make([]string, len(orgIDs))
		for i := range orgIDs {
			ph[i] = "?"
			args = append(args, orgIDs[i])
		}
		parts = append(parts, "scope_org_id IN ("+strings.Join(ph, ",")+")")
	}
	return parts, args
}

// ListZAPJobs returns ZAP jobs newest first within caller scope (fail-closed).
func (d *SQLDirectory) ListZAPJobs(f ZAPJobFilter) (out []ZAPJob, err error) {
	where, args, empty := buildZAPJobWhere(f)
	if empty {
		return []ZAPJob{}, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = defaultZAPJobLimit
	}
	if limit > maxZAPJobLimit {
		limit = maxZAPJobLimit
	}
	offset := max(f.Offset, 0)
	// #nosec G202 -- static SQL clause assembly; values are parameterized
	query := `SELECT id, trigger_type, source_report_id, action, dry_run, scope_type,
		scope_domain_id, scope_org_id, scope_mailbox, criteria_json, reason, status, requested_by,
		mailboxes_scanned, messages_scanned, messages_matched, messages_purged, messages_failed,
		rolled_back_count, error_text, started_at, finished_at
		FROM zap_jobs` + where + ` ORDER BY id DESC LIMIT ? OFFSET ?`
	qArgs := append(append([]any(nil), args...), limit, offset)
	rows, err := d.db.Query(query, qArgs...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = make([]ZAPJob, 0)
	for rows.Next() {
		j, sErr := scanZAPJob(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// ListZAPJobItems returns all per-message remediation items for jobID.
func (d *SQLDirectory) ListZAPJobItems(jobID int64) (out []ZAPJobItem, err error) {
	rows, err := d.db.Query(`SELECT id, job_id, mailbox, domain_id, node_id, orig_folder_id,
		orig_folder_path, message_id, new_message_id, quarantine_id, internet_msg_id, sender,
		subject, match_reason, action_taken, status, error_text, processed_at, rolled_back_at, rolled_back_by
		FROM zap_job_items WHERE job_id = ? ORDER BY id ASC`, jobID)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = make([]ZAPJobItem, 0)
	for rows.Next() {
		var it ZAPJobItem
		if err = rows.Scan(
			&it.ID, &it.JobID, &it.Mailbox, &it.DomainID, &it.NodeID, &it.OrigFolderID,
			&it.OrigFolderPath, &it.MessageID, &it.NewMessageID, &it.QuarantineID, &it.InternetMsgID, &it.Sender,
			&it.Subject, &it.MatchReason, &it.ActionTaken, &it.Status, &it.ErrorText, &it.ProcessedAt, &it.RolledBackAt, &it.RolledBackBy,
		); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// MarkZAPItemRolledBack transitions a purged ZAP job item to rolled_back atomically.
func (d *SQLDirectory) MarkZAPItemRolledBack(itemID int64, actor string, when int64) (bool, error) {
	res, err := d.db.Exec(`UPDATE zap_job_items
		SET status = ?, rolled_back_at = ?, rolled_back_by = ?
		WHERE id = ? AND status = ?`,
		ZAPItemStatusRolledBack, when, capString(actor, 320), itemID, ZAPItemStatusPurged,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// UpdateZAPJobRollbackCounts recomputes rolled_back_count and status on a ZAP job.
func (d *SQLDirectory) UpdateZAPJobRollbackCounts(jobID int64) (ZAPJob, error) {
	var purgedLeft, rolledBack int
	if err := d.db.QueryRow(`SELECT
		COALESCE(SUM(CASE WHEN status = ? THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN status = ? THEN 1 ELSE 0 END), 0)
		FROM zap_job_items WHERE job_id = ?`,
		ZAPItemStatusPurged, ZAPItemStatusRolledBack, jobID,
	).Scan(&purgedLeft, &rolledBack); err != nil {
		return ZAPJob{}, err
	}
	status := ZAPJobStatusPartialRollback
	if rolledBack > 0 && purgedLeft == 0 {
		status = ZAPJobStatusRolledBack
	}
	res, err := d.db.Exec(`UPDATE zap_jobs SET rolled_back_count = ?, status = ? WHERE id = ?`, rolledBack, status, jobID)
	if err != nil {
		return ZAPJob{}, err
	}
	if cErr := checkExecResult(res); cErr != nil {
		return ZAPJob{}, cErr
	}
	j, found, err := d.GetZAPJob(jobID)
	if err != nil {
		return ZAPJob{}, err
	}
	if !found {
		return ZAPJob{}, sql.ErrNoRows
	}
	return j, nil
}

// EncodeZAPCriteria marshals ZAP criteria cleanly for storage in zap_jobs.criteria_json.
func EncodeZAPCriteria(c ZAPCriteria) string {
	b, err := json.Marshal(NormalizeZAPCriteria(c))
	if err != nil {
		return "{}"
	}
	return string(b)
}
