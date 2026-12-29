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

// Mail Merge operator setting bounds and default values.
const (
	DefaultMailMergeMaxRecipients = 500
	DefaultMailMergeMaxJobsPerDay = 20
	DefaultMailMergeSendDelayMS   = 250
	MaxMailMergeRecipientsCap     = 10000
	MaxMailMergeJobsPerDayCap     = 500
	MaxMailMergeSendDelayMS       = 60000

	MailMergeStatusQueued    = "queued"
	MailMergeStatusRunning   = "running"
	MailMergeStatusCompleted = "completed"
	MailMergeStatusPartial   = "partial"
	MailMergeStatusFailed    = "failed"
	MailMergeStatusCancelled = "cancelled"

	MailMergeRcptPending    = "pending"
	MailMergeRcptProcessing = "processing"
	MailMergeRcptSent       = "sent"
	MailMergeRcptFailed     = "failed"
	MailMergeRcptCancelled  = "cancelled"

	maxMailMergeSubjectLen = 512
	maxMailMergeBodyLen    = 262144
	maxMailMergeErrLen     = 512
	maxMailMergeSourceLen  = 255
)

// ErrMailMergeNotFound indicates the requested job does not exist or belongs to another user.
var ErrMailMergeNotFound = errors.New("directory: mail merge job not found")

// MailMergeSettings stores operator-managed policy limits for Webmail Mail Merge.
type MailMergeSettings struct {
	Enabled             bool  `json:"enabled"`
	MaxRecipientsPerJob int   `json:"max_recipients_per_job"`
	MaxJobsPerDay       int   `json:"max_jobs_per_day"`
	SendDelayMS         int   `json:"send_delay_ms"`
	AllowExternal       bool  `json:"allow_external"`
	UpdatedAt           int64 `json:"updated_at"`
}

// MailMergeRecipientInput defines one recipient row submitted when creating a job.
type MailMergeRecipientInput struct {
	Email string            `json:"email"`
	Vars  map[string]string `json:"vars,omitempty"`
}

// MailMergeCreateInput holds validated parameters for enqueuing a Mail Merge batch job.
type MailMergeCreateInput struct {
	UserEmail       string
	FromAddr        string
	MailboxPath     string
	SourceType      string
	SourceLabel     string
	SubjectTemplate string
	BodyTemplate    string
	IsHTML          bool
	SaveSentCopy    bool
	Recipients      []MailMergeRecipientInput
}

// MailMergeJob summarizes one queued, running, or completed Mail Merge batch job.
type MailMergeJob struct {
	ID              string               `json:"id"`
	UserID          int64                `json:"user_id"`
	UserEmail       string               `json:"user_email"`
	FromAddr        string               `json:"from_addr"`
	MailboxPath     string               `json:"mailbox_path,omitempty"`
	SourceType      string               `json:"source_type"`
	SourceLabel     string               `json:"source_label"`
	SubjectTemplate string               `json:"subject_template"`
	BodyTemplate    string               `json:"body_template,omitempty"`
	IsHTML          bool                 `json:"is_html"`
	SaveSentCopy    bool                 `json:"save_sent_copy"`
	Status          string               `json:"status"`
	TotalCount      int                  `json:"total_count"`
	SentCount       int                  `json:"sent_count"`
	FailedCount     int                  `json:"failed_count"`
	SkippedCount    int                  `json:"skipped_count"`
	LastError       string               `json:"last_error,omitempty"`
	CreatedAt       int64                `json:"created_at"`
	StartedAt       int64                `json:"started_at"`
	CompletedAt     int64                `json:"completed_at"`
	UpdatedAt       int64                `json:"updated_at"`
	Recipients      []MailMergeRecipient `json:"recipients,omitempty"`
}

// MailMergeRecipient represents one per-recipient delivery task in a Mail Merge job.
type MailMergeRecipient struct {
	ID              int64             `json:"id"`
	JobID           string            `json:"job_id"`
	RowIndex        int               `json:"row_index"`
	RecipientEmail  string            `json:"recipient_email"`
	Vars            map[string]string `json:"vars,omitempty"`
	Status          string            `json:"status"`
	ClaimedBy       string            `json:"claimed_by,omitempty"`
	ClaimedAt       int64             `json:"claimed_at,omitempty"`
	RenderedSubject string            `json:"rendered_subject,omitempty"`
	ErrorMsg        string            `json:"error_msg,omitempty"`
	SentAt          int64             `json:"sent_at,omitempty"`
}

// MailMergeWorkItem bundles a claimed recipient with its parent job templates.
type MailMergeWorkItem struct {
	Recipient MailMergeRecipient
	Job       MailMergeJob
}

// DefaultMailMergeSettings returns the built-in Mail Merge policy defaults.
func DefaultMailMergeSettings() MailMergeSettings {
	return MailMergeSettings{
		Enabled:             true,
		MaxRecipientsPerJob: DefaultMailMergeMaxRecipients,
		MaxJobsPerDay:       DefaultMailMergeMaxJobsPerDay,
		SendDelayMS:         DefaultMailMergeSendDelayMS,
		AllowExternal:       true,
	}
}

// ValidateMailMergeSettings checks operator-supplied bounds on MailMergeSettings.
func ValidateMailMergeSettings(st MailMergeSettings) error {
	if st.MaxRecipientsPerJob < 1 || st.MaxRecipientsPerJob > MaxMailMergeRecipientsCap {
		return fmt.Errorf("directory: max_recipients_per_job must be 1..%d", MaxMailMergeRecipientsCap)
	}
	if st.MaxJobsPerDay < 1 || st.MaxJobsPerDay > MaxMailMergeJobsPerDayCap {
		return fmt.Errorf("directory: max_jobs_per_day must be 1..%d", MaxMailMergeJobsPerDayCap)
	}
	if st.SendDelayMS < 0 || st.SendDelayMS > MaxMailMergeSendDelayMS {
		return fmt.Errorf("directory: send_delay_ms must be 0..%d", MaxMailMergeSendDelayMS)
	}
	return nil
}

// GetMailMergeSettings returns the stored Mail Merge operator policy.
func (d *SQLDirectory) GetMailMergeSettings() (MailMergeSettings, bool, error) {
	var st MailMergeSettings
	var enabled, allowExt int
	err := d.db.QueryRow(
		`SELECT enabled, max_recipients_per_job, max_jobs_per_day, send_delay_ms, allow_external, updated_at
		   FROM mail_merge_settings WHERE id = 1`,
	).Scan(&enabled, &st.MaxRecipientsPerJob, &st.MaxJobsPerDay, &st.SendDelayMS, &allowExt, &st.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultMailMergeSettings(), false, nil
	}
	if err != nil {
		return MailMergeSettings{}, false, err
	}
	st.Enabled = enabled != 0
	st.AllowExternal = allowExt != 0
	return st, true, nil
}

// SetMailMergeSettings validates and persists Mail Merge operator policy.
func (d *SQLDirectory) SetMailMergeSettings(st MailMergeSettings) error {
	if err := ValidateMailMergeSettings(st); err != nil {
		return err
	}
	_, err := d.db.Exec(
		`INSERT INTO mail_merge_settings (id, enabled, max_recipients_per_job, max_jobs_per_day, send_delay_ms, allow_external, updated_at)
		 VALUES (1, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   enabled = VALUES(enabled),
		   max_recipients_per_job = VALUES(max_recipients_per_job),
		   max_jobs_per_day = VALUES(max_jobs_per_day),
		   send_delay_ms = VALUES(send_delay_ms),
		   allow_external = VALUES(allow_external),
		   updated_at = VALUES(updated_at)`,
		boolToInt(st.Enabled), st.MaxRecipientsPerJob, st.MaxJobsPerDay, st.SendDelayMS,
		boolToInt(st.AllowExternal), time.Now().Unix(),
	)
	return err
}

// CreateMailMergeJob inserts a Mail Merge job and all recipient rows in one transaction.
func (d *SQLDirectory) CreateMailMergeJob(in MailMergeCreateInput) (job MailMergeJob, err error) {
	if err := validateMailMergeCreateInput(in); err != nil {
		return MailMergeJob{}, err
	}
	userEmail := strings.ToLower(strings.TrimSpace(in.UserEmail))
	userID, found, err := d.lookupUserID(userEmail)
	if err != nil {
		return MailMergeJob{}, err
	}
	if !found {
		return MailMergeJob{}, sql.ErrNoRows
	}
	jobID, err := randomMailMergeID()
	if err != nil {
		return MailMergeJob{}, err
	}
	now := time.Now().Unix()
	tx, err := d.db.Begin()
	if err != nil {
		return MailMergeJob{}, err
	}
	defer rollbackTx(tx, &err)
	if _, err := tx.Exec(
		`INSERT INTO mail_merge_jobs
		   (id, user_id, user_email, from_addr, mailbox_path, source_type, source_label,
		    subject_template, body_template, is_html, save_sent_copy, status,
		    total_count, sent_count, failed_count, skipped_count, last_error,
		    created_at, started_at, completed_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 0, '', ?, 0, 0, ?)`,
		jobID, userID, userEmail, strings.ToLower(strings.TrimSpace(in.FromAddr)),
		strings.TrimSpace(in.MailboxPath), strings.ToLower(strings.TrimSpace(in.SourceType)),
		truncateRunes(strings.TrimSpace(in.SourceLabel), maxMailMergeSourceLen),
		in.SubjectTemplate, in.BodyTemplate, boolToInt(in.IsHTML), boolToInt(in.SaveSentCopy),
		MailMergeStatusQueued, len(in.Recipients), now, now,
	); err != nil {
		return MailMergeJob{}, err
	}
	if err := insertMailMergeRecipientsTx(tx, jobID, in.Recipients); err != nil {
		return MailMergeJob{}, err
	}
	if err := tx.Commit(); err != nil {
		return MailMergeJob{}, err
	}
	return MailMergeJob{
		ID: jobID, UserID: userID, UserEmail: userEmail,
		FromAddr:        strings.ToLower(strings.TrimSpace(in.FromAddr)),
		SourceType:      strings.ToLower(strings.TrimSpace(in.SourceType)),
		SourceLabel:     truncateRunes(strings.TrimSpace(in.SourceLabel), maxMailMergeSourceLen),
		SubjectTemplate: in.SubjectTemplate, IsHTML: in.IsHTML, SaveSentCopy: in.SaveSentCopy,
		Status: MailMergeStatusQueued, TotalCount: len(in.Recipients), CreatedAt: now, UpdatedAt: now,
	}, nil
}

func validateMailMergeCreateInput(in MailMergeCreateInput) error {
	if strings.TrimSpace(in.UserEmail) == "" || strings.TrimSpace(in.FromAddr) == "" {
		return errors.New("directory: mail merge requires user and from addresses")
	}
	if strings.TrimSpace(in.SubjectTemplate) == "" || len(in.SubjectTemplate) > maxMailMergeSubjectLen {
		return fmt.Errorf("directory: subject_template must be 1..%d bytes", maxMailMergeSubjectLen)
	}
	if strings.TrimSpace(in.BodyTemplate) == "" || len(in.BodyTemplate) > maxMailMergeBodyLen {
		return fmt.Errorf("directory: body_template must be 1..%d bytes", maxMailMergeBodyLen)
	}
	if len(in.Recipients) == 0 {
		return errors.New("directory: mail merge requires at least one recipient")
	}
	return nil
}

func insertMailMergeRecipientsTx(tx *sql.Tx, jobID string, recs []MailMergeRecipientInput) error {
	for i := range recs {
		varsJSON := "{}"
		if len(recs[i].Vars) > 0 {
			b, err := json.Marshal(recs[i].Vars)
			if err != nil {
				return err
			}
			varsJSON = string(b)
		}
		if _, err := tx.Exec(
			`INSERT INTO mail_merge_recipients (job_id, row_index, recipient_email, vars_json, status)
			 VALUES (?, ?, ?, ?, ?)`,
			jobID, i+1, strings.ToLower(strings.TrimSpace(recs[i].Email)), varsJSON, MailMergeRcptPending,
		); err != nil {
			return err
		}
	}
	return nil
}

func randomMailMergeID() (string, error) {
	var buf [12]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return "mm-" + hex.EncodeToString(buf[:]), nil
}

// CountUserMailMergeJobsSince returns how many jobs userEmail created at or after sinceUnix.
func (d *SQLDirectory) CountUserMailMergeJobsSince(userEmail string, sinceUnix int64) (int, error) {
	var count int
	err := d.db.QueryRow(
		`SELECT COUNT(*) FROM mail_merge_jobs WHERE user_email = ? AND created_at >= ?`,
		strings.ToLower(strings.TrimSpace(userEmail)), sinceUnix,
	).Scan(&count)
	return count, err
}

const selectMailMergeJobCols = `id, user_id, user_email, from_addr, mailbox_path, source_type, source_label, subject_template, body_template, is_html, save_sent_copy, status, total_count, sent_count, failed_count, skipped_count, last_error, created_at, started_at, completed_at, updated_at`

func scanMailMergeJob(scan func(...any) error, includeBody bool) (MailMergeJob, error) {
	var j MailMergeJob
	var isHTML, saveSent int
	var body string
	if err := scan(
		&j.ID, &j.UserID, &j.UserEmail, &j.FromAddr, &j.MailboxPath, &j.SourceType, &j.SourceLabel,
		&j.SubjectTemplate, &body, &isHTML, &saveSent, &j.Status,
		&j.TotalCount, &j.SentCount, &j.FailedCount, &j.SkippedCount, &j.LastError,
		&j.CreatedAt, &j.StartedAt, &j.CompletedAt, &j.UpdatedAt,
	); err != nil {
		return MailMergeJob{}, err
	}
	j.IsHTML = isHTML != 0
	j.SaveSentCopy = saveSent != 0
	if includeBody {
		j.BodyTemplate = body
	}
	return j, nil
}

// ListMailMergeJobsForUser returns recent Mail Merge jobs owned by userEmail.
func (d *SQLDirectory) ListMailMergeJobsForUser(userEmail string, limit int) (out []MailMergeJob, err error) {
	limit = clampMailMergeLimit(limit)
	rows, err := d.db.Query(
		`SELECT `+selectMailMergeJobCols+` FROM mail_merge_jobs WHERE user_email = ? ORDER BY created_at DESC LIMIT ?`,
		strings.ToLower(strings.TrimSpace(userEmail)), limit,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		j, sErr := scanMailMergeJob(rows.Scan, false)
		if sErr != nil {
			return nil, sErr
		}
		j.MailboxPath = ""
		out = append(out, j)
	}
	return out, rows.Err()
}

// AdminListMailMergeJobs returns recent Mail Merge jobs matching optional filters.
func (d *SQLDirectory) AdminListMailMergeJobs(userFilter, status string, limit int) (out []MailMergeJob, err error) {
	limit = clampMailMergeLimit(limit)
	clauses := []string{"1=1"}
	var args []any
	if u := strings.ToLower(strings.TrimSpace(userFilter)); u != "" {
		clauses = append(clauses, "user_email = ?")
		args = append(args, u)
	}
	if st := strings.ToLower(strings.TrimSpace(status)); st != "" && st != "all" {
		clauses = append(clauses, "status = ?")
		args = append(args, st)
	}
	args = append(args, limit)
	rows, err := d.db.Query(
		// #nosec G202 -- selectMailMergeJobCols and clauses are static literals; values are parameterized
		`SELECT `+selectMailMergeJobCols+` FROM mail_merge_jobs WHERE `+strings.Join(clauses, " AND ")+` ORDER BY created_at DESC LIMIT ?`,
		args...,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		j, sErr := scanMailMergeJob(rows.Scan, false)
		if sErr != nil {
			return nil, sErr
		}
		j.MailboxPath = ""
		out = append(out, j)
	}
	return out, rows.Err()
}

// GetMailMergeJobForUser returns one job and its recipient statuses when owned by userEmail.
func (d *SQLDirectory) GetMailMergeJobForUser(id, userEmail string) (job MailMergeJob, found bool, err error) {
	row := d.db.QueryRow(
		`SELECT `+selectMailMergeJobCols+` FROM mail_merge_jobs WHERE id = ? AND user_email = ?`,
		strings.TrimSpace(id), strings.ToLower(strings.TrimSpace(userEmail)),
	)
	j, err := scanMailMergeJob(row.Scan, true)
	if errors.Is(err, sql.ErrNoRows) {
		return MailMergeJob{}, false, nil
	}
	if err != nil {
		return MailMergeJob{}, false, err
	}
	j.MailboxPath = ""
	j.Recipients, err = d.listMailMergeRecipients(j.ID)
	if err != nil {
		return MailMergeJob{}, false, err
	}
	return j, true, nil
}

func (d *SQLDirectory) listMailMergeRecipients(jobID string) (out []MailMergeRecipient, err error) {
	rows, err := d.db.Query(
		`SELECT id, job_id, row_index, recipient_email, vars_json, status, claimed_by, claimed_at, rendered_subject, error_msg, sent_at
		   FROM mail_merge_recipients WHERE job_id = ? ORDER BY row_index ASC`,
		jobID,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		r, sErr := scanMailMergeRecipient(rows.Scan)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func scanMailMergeRecipient(scan func(...any) error) (MailMergeRecipient, error) {
	var r MailMergeRecipient
	var varsJSON string
	if err := scan(&r.ID, &r.JobID, &r.RowIndex, &r.RecipientEmail, &varsJSON, &r.Status, &r.ClaimedBy, &r.ClaimedAt, &r.RenderedSubject, &r.ErrorMsg, &r.SentAt); err != nil {
		return MailMergeRecipient{}, err
	}
	if strings.TrimSpace(varsJSON) != "" {
		if err := json.Unmarshal([]byte(varsJSON), &r.Vars); err != nil {
			return MailMergeRecipient{}, err
		}
	}
	return r, nil
}

func (d *SQLDirectory) cancelMailMergeJobTx(id, email string, nowUnix int64) (err error) {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	var curStatus string
	err = tx.QueryRow(`SELECT status FROM mail_merge_jobs WHERE id = ? AND user_email = ? FOR UPDATE`, id, email).Scan(&curStatus)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrMailMergeNotFound
	}
	if err != nil {
		return err
	}
	if curStatus == MailMergeStatusQueued || curStatus == MailMergeStatusRunning {
		if _, err := tx.Exec(
			`UPDATE mail_merge_recipients SET status = ?, claimed_by = '', claimed_at = 0 WHERE job_id = ? AND status = ?`,
			MailMergeRcptCancelled, id, MailMergeRcptPending,
		); err != nil {
			return err
		}
		if err := refreshMailMergeJobCountersTx(tx, id, true, "", nowUnix); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// CancelMailMergeJob cancels pending recipients for a job owned by userEmail.
func (d *SQLDirectory) CancelMailMergeJob(id, userEmail string, nowUnix int64) (MailMergeJob, error) {
	id = strings.TrimSpace(id)
	email := strings.ToLower(strings.TrimSpace(userEmail))
	if err := d.cancelMailMergeJobTx(id, email, nowUnix); err != nil {
		return MailMergeJob{}, err
	}
	got, found, err := d.GetMailMergeJobForUser(id, email)
	if err != nil {
		return MailMergeJob{}, err
	}
	if !found {
		return MailMergeJob{}, ErrMailMergeNotFound
	}
	return got, nil
}

// ClaimNextMailMergeRecipient atomically claims one pending recipient across pods.
func (d *SQLDirectory) ClaimNextMailMergeRecipient(workerID string, nowUnix int64) (item MailMergeWorkItem, found bool, err error) {
	tx, err := d.db.Begin()
	if err != nil {
		return MailMergeWorkItem{}, false, err
	}
	defer rollbackTx(tx, &err)
	row := tx.QueryRow(
		`SELECT r.id, r.job_id, r.row_index, r.recipient_email, r.vars_json, r.status,
		        r.claimed_by, r.claimed_at, r.rendered_subject, r.error_msg, r.sent_at
		   FROM mail_merge_recipients r
		   JOIN mail_merge_jobs j ON j.id = r.job_id
		  WHERE r.status = ? AND j.status IN (?, ?)
		  ORDER BY r.id ASC
		  LIMIT 1
		  FOR UPDATE SKIP LOCKED`,
		MailMergeRcptPending, MailMergeStatusQueued, MailMergeStatusRunning,
	)
	rec, err := scanMailMergeRecipient(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return MailMergeWorkItem{}, false, nil
	}
	if err != nil {
		return MailMergeWorkItem{}, false, err
	}
	if _, err := tx.Exec(
		`UPDATE mail_merge_recipients SET status = ?, claimed_by = ?, claimed_at = ? WHERE id = ?`,
		MailMergeRcptProcessing, workerID, nowUnix, rec.ID,
	); err != nil {
		return MailMergeWorkItem{}, false, err
	}
	if _, err := tx.Exec(
		`UPDATE mail_merge_jobs SET status = ?, started_at = IF(started_at = 0, ?, started_at), updated_at = ? WHERE id = ? AND status = ?`,
		MailMergeStatusRunning, nowUnix, nowUnix, rec.JobID, MailMergeStatusQueued,
	); err != nil {
		return MailMergeWorkItem{}, false, err
	}
	jRow := tx.QueryRow(`SELECT `+selectMailMergeJobCols+` FROM mail_merge_jobs WHERE id = ?`, rec.JobID)
	job, err := scanMailMergeJob(jRow.Scan, true)
	if err != nil {
		return MailMergeWorkItem{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return MailMergeWorkItem{}, false, err
	}
	rec.Status = MailMergeRcptProcessing
	rec.ClaimedBy = workerID
	rec.ClaimedAt = nowUnix
	return MailMergeWorkItem{Recipient: rec, Job: job}, true, nil
}

// CompleteMailMergeRecipient records a delivery outcome and updates parent job status.
func (d *SQLDirectory) CompleteMailMergeRecipient(recID int64, jobID, status, renderedSubject, errMsg string, nowUnix int64) (err error) {
	if status != MailMergeRcptSent && status != MailMergeRcptFailed && status != MailMergeRcptCancelled {
		return fmt.Errorf("directory: invalid recipient terminal status %q", status)
	}
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	sentAt := int64(0)
	if status == MailMergeRcptSent {
		sentAt = nowUnix
	}
	if _, err := tx.Exec(
		`UPDATE mail_merge_recipients
		    SET status = ?, rendered_subject = ?, error_msg = ?, sent_at = ?, claimed_by = '', claimed_at = 0
		  WHERE id = ? AND job_id = ?`,
		status, truncateRunes(renderedSubject, maxMailMergeSubjectLen),
		truncateRunes(errMsg, maxMailMergeErrLen), sentAt, recID, jobID,
	); err != nil {
		return err
	}
	if err := refreshMailMergeJobCountersTx(tx, jobID, false, truncateRunes(errMsg, maxMailMergeErrLen), nowUnix); err != nil {
		return err
	}
	return tx.Commit()
}

func refreshMailMergeJobCountersTx(tx *sql.Tx, jobID string, forceCancel bool, lastErr string, nowUnix int64) error {
	var sent, failed, cancelled, remaining int
	if err := tx.QueryRow(
		`SELECT
		    COALESCE(SUM(status = 'sent'), 0),
		    COALESCE(SUM(status = 'failed'), 0),
		    COALESCE(SUM(status = 'cancelled'), 0),
		    COALESCE(SUM(status IN ('pending', 'processing')), 0)
		   FROM mail_merge_recipients WHERE job_id = ?`,
		jobID,
	).Scan(&sent, &failed, &cancelled, &remaining); err != nil {
		return err
	}
	nextStatus, completedAt := deriveMailMergeJobStatus(sent, failed, cancelled, remaining, forceCancel, nowUnix)
	_, err := tx.Exec(
		`UPDATE mail_merge_jobs
		    SET sent_count = ?, failed_count = ?, skipped_count = ?, status = ?,
		        last_error = IF(? <> '', ?, last_error),
		        completed_at = IF(completed_at = 0 AND ? > 0, ?, completed_at),
		        updated_at = ?
		  WHERE id = ?`,
		sent, failed, cancelled, nextStatus, lastErr, lastErr, completedAt, completedAt, nowUnix, jobID,
	)
	return err
}

func deriveMailMergeJobStatus(sent, failed, cancelled, remaining int, forceCancel bool, nowUnix int64) (string, int64) {
	if remaining > 0 {
		if forceCancel {
			return MailMergeStatusCancelled, 0
		}
		return MailMergeStatusRunning, 0
	}
	return deriveTerminalMergeStatus(sent, failed, cancelled, forceCancel), nowUnix
}

func deriveTerminalMergeStatus(sent, failed, cancelled int, forceCancel bool) string {
	if forceCancel {
		return MailMergeStatusCancelled
	}
	if cancelled > 0 && sent == 0 && failed == 0 {
		return MailMergeStatusCancelled
	}
	if failed > 0 && sent == 0 {
		return MailMergeStatusFailed
	}
	if failed > 0 || cancelled > 0 {
		return MailMergeStatusPartial
	}
	return MailMergeStatusCompleted
}

// ReclaimStaleMailMergeRecipients returns processing rows older than staleBefore to pending.
func (d *SQLDirectory) ReclaimStaleMailMergeRecipients(staleBefore int64) (int64, error) {
	res, err := d.db.Exec(
		`UPDATE mail_merge_recipients SET status = ?, claimed_by = '', claimed_at = 0
		  WHERE status = ? AND claimed_at > 0 AND claimed_at < ?`,
		MailMergeRcptPending, MailMergeRcptProcessing, staleBefore,
	)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// PruneOldMailMergeJobs deletes completed/failed/cancelled jobs older than olderThan.
func (d *SQLDirectory) PruneOldMailMergeJobs(olderThan int64) (int64, error) {
	res, err := d.db.Exec(
		`DELETE FROM mail_merge_jobs WHERE status IN (?, ?, ?, ?) AND updated_at < ?`,
		MailMergeStatusCompleted, MailMergeStatusPartial, MailMergeStatusFailed, MailMergeStatusCancelled, olderThan,
	)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func clampMailMergeLimit(limit int) int {
	if limit <= 0 || limit > 200 {
		return 50
	}
	return limit
}
