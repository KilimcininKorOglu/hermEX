package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Migration settings bounds and async migration job states.
const (
	DefaultMigrationMaxUploadBytes int64 = 512 << 20
	MinMigrationMaxUploadBytes     int64 = 1 << 20
	MaxMigrationMaxUploadBytes     int64 = 4 << 30
	DefaultMigrationMaxConcurrent  int   = 2
	MaxMigrationMaxConcurrent      int   = 16
	DefaultMigrationIMAPBatchSize  int   = 50
	MaxMigrationIMAPBatchSize      int   = 500

	MigrationKindIMAPSync   = "imap_sync"
	MigrationKindMBOXImport = "mbox_import"
	MigrationKindPSTImport  = "pst_import"
	MigrationKindCSVUsers   = "csv_users"
	MigrationKindCSVAliases = "csv_aliases"
	MigrationKindPodMove    = "pod_move"

	MigrationStatusPending   = "pending"
	MigrationStatusRunning   = "running"
	MigrationStatusPaused    = "paused"
	MigrationStatusDone      = "done"
	MigrationStatusFailed    = "failed"
	MigrationStatusCancelled = "cancelled"
)

// MigrationSettings stores global operator limits for migration uploads and jobs.
type MigrationSettings struct {
	MaxUploadBytes    int64
	MaxConcurrentJobs int
	IMAPBatchSize     int
}

// MigrationProgress tracks live counts and current folder progress for one job.
type MigrationProgress struct {
	TotalItems    int64
	CopiedItems   int64
	SkippedItems  int64
	FailedItems   int64
	FoldersTotal  int
	FoldersDone   int
	CurrentFolder string
}

// MigrationJob represents one bulk migration or archive import task.
// SourcePass is excluded from JSON serialization and only decoded for worker claim.
type MigrationJob struct {
	ID            int64
	Kind          string
	Status        string
	DomainID      int64
	TargetEmail   string
	SourceHost    string
	SourcePort    int
	SourceTLS     string
	SourceVerify  bool
	SourceUser    string
	SourcePass    string `json:"-"`
	SourcePassSet bool
	SourcePath    string
	OptionsJSON   string
	Progress      MigrationProgress
	ErrorSummary  string
	CreatedBy     string
	CreatedAt     int64
	UpdatedAt     int64
	StartedAt     int64
	FinishedAt    int64
}

// ValidMigrationKind reports whether kind is a supported migration job kind.
func ValidMigrationKind(kind string) bool {
	switch kind {
	case MigrationKindIMAPSync, MigrationKindMBOXImport, MigrationKindPSTImport, MigrationKindCSVUsers, MigrationKindCSVAliases, MigrationKindPodMove:
		return true
	default:
		return false
	}
}

// ValidMigrationSettings validates operator bounds on migration settings.
func ValidMigrationSettings(s MigrationSettings) error {
	if s.MaxUploadBytes < MinMigrationMaxUploadBytes || s.MaxUploadBytes > MaxMigrationMaxUploadBytes {
		return fmt.Errorf("directory: max_upload_bytes must be between %d and %d", MinMigrationMaxUploadBytes, MaxMigrationMaxUploadBytes)
	}
	if s.MaxConcurrentJobs < 1 || s.MaxConcurrentJobs > MaxMigrationMaxConcurrent {
		return fmt.Errorf("directory: max_concurrent_jobs must be between 1 and %d", MaxMigrationMaxConcurrent)
	}
	if s.IMAPBatchSize < 1 || s.IMAPBatchSize > MaxMigrationIMAPBatchSize {
		return fmt.Errorf("directory: imap_batch_size must be between 1 and %d", MaxMigrationIMAPBatchSize)
	}
	return nil
}

// GetMigrationSettings reads the global migration settings row (id = 1).
func (d *SQLDirectory) GetMigrationSettings() (MigrationSettings, bool, error) {
	var s MigrationSettings
	err := d.db.QueryRow(
		`SELECT max_upload_bytes, max_concurrent_jobs, imap_batch_size
		   FROM migration_settings WHERE id = 1`,
	).Scan(&s.MaxUploadBytes, &s.MaxConcurrentJobs, &s.IMAPBatchSize)
	if errors.Is(err, sql.ErrNoRows) {
		return MigrationSettings{}, false, nil
	}
	if err != nil {
		return MigrationSettings{}, false, err
	}
	return s, true, nil
}

// SetMigrationSettings validates and persists the global migration settings row.
func (d *SQLDirectory) SetMigrationSettings(s MigrationSettings) error {
	if err := ValidMigrationSettings(s); err != nil {
		return err
	}
	_, err := d.db.Exec(
		`INSERT INTO migration_settings (id, max_upload_bytes, max_concurrent_jobs, imap_batch_size, updated_at)
		 VALUES (1, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   max_upload_bytes = VALUES(max_upload_bytes),
		   max_concurrent_jobs = VALUES(max_concurrent_jobs),
		   imap_batch_size = VALUES(imap_batch_size),
		   updated_at = VALUES(updated_at)`,
		s.MaxUploadBytes, s.MaxConcurrentJobs, s.IMAPBatchSize, time.Now().Unix(),
	)
	return err
}

// CreateMigrationJob inserts a pending migration job, wrapping SourcePass under key_secret.
func (d *SQLDirectory) CreateMigrationJob(j MigrationJob) (int64, error) {
	if !ValidMigrationKind(j.Kind) {
		return 0, fmt.Errorf("directory: invalid migration kind %q", j.Kind)
	}
	sealed, err := d.wrapKey(wrapMigration, j.SourcePass)
	if err != nil {
		return 0, err
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`INSERT INTO migration_jobs
		  (kind, status, domain_id, target_email, source_host, source_port, source_tls,
		   source_verify, source_user, source_pass_enc, source_path, options_json,
		   total_items, copied_items, skipped_items, failed_items, folders_total, folders_done,
		   current_folder, error_summary, created_by, created_at, updated_at, started_at, finished_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0)`,
		j.Kind, MigrationStatusPending, j.DomainID, strings.TrimSpace(j.TargetEmail),
		strings.TrimSpace(j.SourceHost), j.SourcePort, strings.TrimSpace(j.SourceTLS),
		j.SourceVerify, strings.TrimSpace(j.SourceUser), sealed, strings.TrimSpace(j.SourcePath),
		j.OptionsJSON, j.Progress.TotalItems, j.Progress.CopiedItems, j.Progress.SkippedItems,
		j.Progress.FailedItems, j.Progress.FoldersTotal, j.Progress.FoldersDone,
		capString(j.Progress.CurrentFolder, 255), capString(j.ErrorSummary, 1024),
		strings.TrimSpace(j.CreatedBy), now, now,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

const migrationJobCols = `id, kind, status, domain_id, target_email, source_host, source_port,
	source_tls, source_verify, source_user, source_pass_enc, source_path, options_json,
	total_items, copied_items, skipped_items, failed_items, folders_total, folders_done,
	current_folder, error_summary, created_by, created_at, updated_at, started_at, finished_at`

func scanMigrationJobRow(sc interface{ Scan(...any) error }) (MigrationJob, string, error) {
	var j MigrationJob
	var sealed string
	var opts sql.NullString
	err := sc.Scan(
		&j.ID, &j.Kind, &j.Status, &j.DomainID, &j.TargetEmail, &j.SourceHost, &j.SourcePort,
		&j.SourceTLS, &j.SourceVerify, &j.SourceUser, &sealed, &j.SourcePath, &opts,
		&j.Progress.TotalItems, &j.Progress.CopiedItems, &j.Progress.SkippedItems,
		&j.Progress.FailedItems, &j.Progress.FoldersTotal, &j.Progress.FoldersDone,
		&j.Progress.CurrentFolder, &j.ErrorSummary, &j.CreatedBy, &j.CreatedAt, &j.UpdatedAt,
		&j.StartedAt, &j.FinishedAt,
	)
	if err != nil {
		return MigrationJob{}, "", err
	}
	j.OptionsJSON = opts.String
	j.SourcePassSet = sealed != ""
	return j, sealed, nil
}

// GetMigrationJob reads one migration job with SourcePass redacted.
func (d *SQLDirectory) GetMigrationJob(id int64) (MigrationJob, bool, error) {
	row := d.db.QueryRow(`SELECT `+migrationJobCols+` FROM migration_jobs WHERE id = ?`, id)
	j, _, err := scanMigrationJobRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return MigrationJob{}, false, nil
	}
	if err != nil {
		return MigrationJob{}, false, err
	}
	return j, true, nil
}

// ListMigrationJobs lists recent migration jobs scoped to domainIDs unless all is true.
func (d *SQLDirectory) ListMigrationJobs(domainIDs []int64, all bool, limit int) (out []MigrationJob, err error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if !all && len(domainIDs) == 0 {
		return nil, nil
	}
	query, args := buildMigrationListQuery(domainIDs, all, limit)
	rows, err := d.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		j, _, sErr := scanMigrationJobRow(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

func buildMigrationListQuery(domainIDs []int64, all bool, limit int) (string, []any) {
	base := `SELECT ` + migrationJobCols + ` FROM migration_jobs`
	if all {
		return base + ` ORDER BY id DESC LIMIT ?`, []any{limit}
	}
	ph := make([]string, len(domainIDs))
	args := make([]any, 0, len(domainIDs)+1)
	for i, did := range domainIDs {
		ph[i] = "?"
		args = append(args, did)
	}
	args = append(args, limit)
	return base + ` WHERE domain_id IN (` + strings.Join(ph, ",") + `) ORDER BY id DESC LIMIT ?`, args
}

// ClaimNextMigrationJob atomically claims the oldest pending job and unwraps SourcePass for the worker.
func (d *SQLDirectory) ClaimNextMigrationJob() (j MigrationJob, ok bool, err error) {
	return d.claimMigrationJob(`SELECT `+migrationJobCols+` FROM migration_jobs WHERE status = ? ORDER BY id LIMIT 1 FOR UPDATE`, MigrationStatusPending)
}

// ClaimNextMigrationJobForHomeserver atomically claims the oldest pending job whose
// target account resides on nodeID.
func (d *SQLDirectory) ClaimNextMigrationJobForHomeserver(nodeID int) (j MigrationJob, ok bool, err error) {
	q := `SELECT m.` + strings.ReplaceAll(migrationJobCols, ", ", ", m.") + `
		FROM migration_jobs m
		LEFT JOIN users u ON u.username = LOWER(m.target_email)
		WHERE m.status = ? AND COALESCE(u.homeserver, 0) = ?
		ORDER BY m.id LIMIT 1 FOR UPDATE`
	return d.claimMigrationJob(q, MigrationStatusPending, nodeID)
}

func (d *SQLDirectory) claimMigrationJob(query string, args ...any) (j MigrationJob, ok bool, err error) {
	tx, err := d.db.Begin()
	if err != nil {
		return MigrationJob{}, false, err
	}
	defer rollbackTx(tx, &err)

	row := tx.QueryRow(query, args...)
	var sealed string
	j, sealed, err = scanMigrationJobRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return MigrationJob{}, false, nil
	}
	if err != nil {
		return MigrationJob{}, false, err
	}
	if err = d.markMigrationClaimed(tx, &j, sealed); err != nil {
		return MigrationJob{}, false, err
	}
	if err = tx.Commit(); err != nil {
		return MigrationJob{}, false, err
	}
	return j, true, nil
}

func (d *SQLDirectory) markMigrationClaimed(tx *sql.Tx, j *MigrationJob, sealed string) error {
	now := time.Now().Unix()
	if _, err := tx.Exec(
		`UPDATE migration_jobs SET status = ?, started_at = IF(started_at=0, ?, started_at), updated_at = ? WHERE id = ?`,
		MigrationStatusRunning, now, now, j.ID,
	); err != nil {
		return err
	}
	j.Status = MigrationStatusRunning
	j.UpdatedAt = now
	if j.StartedAt == 0 {
		j.StartedAt = now
	}
	if sealed == "" {
		return nil
	}
	plain, err := d.unwrapKey(wrapMigration, sealed)
	if err != nil {
		return err
	}
	j.SourcePass = plain.plain
	return nil
}

// UpdateMigrationProgress saves incremental counters and folder status for a running job.
func (d *SQLDirectory) UpdateMigrationProgress(id int64, p MigrationProgress) error {
	_, err := d.db.Exec(
		`UPDATE migration_jobs
		    SET total_items = ?, copied_items = ?, skipped_items = ?, failed_items = ?,
		        folders_total = ?, folders_done = ?, current_folder = ?, updated_at = ?
		  WHERE id = ?`,
		p.TotalItems, p.CopiedItems, p.SkippedItems, p.FailedItems,
		p.FoldersTotal, p.FoldersDone, capString(p.CurrentFolder, 255), time.Now().Unix(), id,
	)
	return err
}

// FinishMigrationJob marks a job terminal and wipes stored source credentials.
func (d *SQLDirectory) FinishMigrationJob(id int64, status string, p MigrationProgress, errSummary string) error {
	now := time.Now().Unix()
	_, err := d.db.Exec(
		`UPDATE migration_jobs
		    SET status = ?, source_pass_enc = '',
		        total_items = ?, copied_items = ?, skipped_items = ?, failed_items = ?,
		        folders_total = ?, folders_done = ?, current_folder = ?,
		        error_summary = ?, updated_at = ?, finished_at = ?
		  WHERE id = ?`,
		status, p.TotalItems, p.CopiedItems, p.SkippedItems, p.FailedItems,
		p.FoldersTotal, p.FoldersDone, capString(p.CurrentFolder, 255),
		capString(errSummary, 1024), now, now, id,
	)
	return err
}

// CancelMigrationJob cancels a pending/paused job immediately (wiping secrets) or reports wasRunning.
func (d *SQLDirectory) CancelMigrationJob(id int64) (wasRunning bool, found bool, err error) {
	tx, err := d.db.Begin()
	if err != nil {
		return false, false, err
	}
	defer rollbackTx(tx, &err)

	var status string
	if err = tx.QueryRow(`SELECT status FROM migration_jobs WHERE id = ? FOR UPDATE`, id).Scan(&status); errors.Is(err, sql.ErrNoRows) {
		return false, false, nil
	} else if err != nil {
		return false, false, err
	}
	if status == MigrationStatusRunning {
		return true, true, nil
	}
	if status == MigrationStatusDone || status == MigrationStatusCancelled {
		return false, true, nil
	}
	now := time.Now().Unix()
	if _, err = tx.Exec(
		`UPDATE migration_jobs SET status = ?, source_pass_enc = '', updated_at = ?, finished_at = ? WHERE id = ?`,
		MigrationStatusCancelled, now, now, id,
	); err != nil {
		return false, false, err
	}
	return false, true, tx.Commit()
}

// ResumeMigrationJob re-queues a paused, failed, or cancelled job, re-wrapping newPass if provided.
func (d *SQLDirectory) ResumeMigrationJob(id int64, newPass string) (bool, error) {
	j, found, err := d.GetMigrationJob(id)
	if err != nil || !found {
		return found, err
	}
	if err := validateResumableJob(j, newPass); err != nil {
		return true, err
	}
	now := time.Now().Unix()
	if newPass != "" {
		return d.requeueJobWithSecret(id, newPass, now)
	}
	res, err := d.db.Exec(
		`UPDATE migration_jobs SET status = ?, error_summary = '', updated_at = ?, finished_at = 0 WHERE id = ?`,
		MigrationStatusPending, now, id,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func validateResumableJob(j MigrationJob, newPass string) error {
	switch j.Status {
	case MigrationStatusPaused, MigrationStatusFailed, MigrationStatusCancelled:
	default:
		return fmt.Errorf("directory: job %d in status %q cannot be resumed", j.ID, j.Status)
	}
	if j.Kind == MigrationKindIMAPSync && newPass == "" && !j.SourcePassSet {
		return errors.New("directory: source password is required to resume finished/cancelled IMAP migration")
	}
	return nil
}

func (d *SQLDirectory) requeueJobWithSecret(id int64, newPass string, now int64) (bool, error) {
	sealed, err := d.wrapKey(wrapMigration, newPass)
	if err != nil {
		return false, err
	}
	res, err := d.db.Exec(
		`UPDATE migration_jobs SET status = ?, source_pass_enc = ?, error_summary = '', updated_at = ?, finished_at = 0 WHERE id = ?`,
		MigrationStatusPending, sealed, now, id,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ResetStaleRunningMigrations marks any running jobs as paused after a daemon restart.
func (d *SQLDirectory) ResetStaleRunningMigrations() (int64, error) {
	res, err := d.db.Exec(
		`UPDATE migration_jobs SET status = ?, updated_at = ? WHERE status = ?`,
		MigrationStatusPaused, time.Now().Unix(), MigrationStatusRunning,
	)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ResetStaleRunningMigrationsForHomeserver marks running jobs for nodeID as paused after node restart.
func (d *SQLDirectory) ResetStaleRunningMigrationsForHomeserver(nodeID int) (int64, error) {
	res, err := d.db.Exec(
		`UPDATE migration_jobs m
		 LEFT JOIN users u ON u.username = LOWER(m.target_email)
		 SET m.status = ?, m.updated_at = ?
		 WHERE m.status = ? AND COALESCE(u.homeserver, 0) = ?`,
		MigrationStatusPaused, time.Now().Unix(), MigrationStatusRunning, nodeID,
	)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ParseMigrationDomainID parses a domain id string safely for scoped jobs.
func ParseMigrationDomainID(raw string) int64 {
	id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil {
		return 0
	}
	return id
}
