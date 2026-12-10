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

	MigrationKindIMAPSync        = "imap_sync"
	MigrationKindM365Graph       = "m365_graph"
	MigrationKindExchangeEWS     = "exchange_ews"
	MigrationKindGoogleWorkspace = "google_workspace"
	MigrationKindMBOXImport      = "mbox_import"
	MigrationKindPSTImport       = "pst_import"
	MigrationKindCSVUsers        = "csv_users"
	MigrationKindCSVAliases      = "csv_aliases"
	MigrationKindPodMove         = "pod_move"

	MigrationStatusPending        = "pending"
	MigrationStatusRunning        = "running"
	MigrationStatusPaused         = "paused"
	MigrationStatusSynced         = "synced"
	MigrationStatusCutoverPending = "cutover_pending"
	MigrationStatusCompleted      = "completed"
	MigrationStatusDone           = "done"
	MigrationStatusFailed         = "failed"
	MigrationStatusCancelled      = "cancelled"

	MigrationPhaseInitial   = "initial"
	MigrationPhaseDelta     = "delta"
	MigrationPhaseCutover   = "cutover"
	MigrationPhaseCompleted = "completed"

	MigrationAuthPassword       = "password"
	MigrationAuthXOAUTH2        = "xoauth2"
	MigrationAuthOAuthBearer    = "oauthbearer"
	MigrationAuthClientCreds    = "client_credentials"
	MigrationAuthRefreshToken   = "refresh_token"
	MigrationAuthServiceAccount = "service_account"
	MigrationAuthEndpoint       = "endpoint"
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

// MigrationJob represents one bulk migration, cloud sync, or archive import task.
// SourcePass and OAuthToken are excluded from JSON serialization and only decoded for worker claim.
type MigrationJob struct {
	ID                  int64
	Kind                string
	Status              string
	Phase               string
	DomainID            int64
	EndpointID          int64
	BatchID             int64
	TargetEmail         string
	SourceHost          string
	SourcePort          int
	SourceTLS           string
	SourceVerify        bool
	SourceUser          string
	SourcePass          string `json:"-"`
	SourcePassSet       bool
	AuthMode            string
	OAuthToken          string `json:"-"`
	OAuthTokenSet       bool
	SourcePath          string
	OptionsJSON         string
	SyncIntervalMinutes int
	NextSyncAt          int64
	LastSyncAt          int64
	CutoverAt           int64
	WatermarkJSON       string
	ReportJSON          string
	Progress            MigrationProgress
	ErrorSummary        string
	CreatedBy           string
	CreatedAt           int64
	UpdatedAt           int64
	StartedAt           int64
	FinishedAt          int64
}

// ValidMigrationKind reports whether kind is a supported migration job kind.
func ValidMigrationKind(kind string) bool {
	switch kind {
	case MigrationKindIMAPSync, MigrationKindM365Graph, MigrationKindExchangeEWS, MigrationKindGoogleWorkspace,
		MigrationKindMBOXImport, MigrationKindPSTImport, MigrationKindCSVUsers, MigrationKindCSVAliases, MigrationKindPodMove:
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

// CreateMigrationJob inserts a pending migration job, wrapping SourcePass and OAuthToken under key_secret.
func (d *SQLDirectory) CreateMigrationJob(j MigrationJob) (int64, error) {
	if !ValidMigrationKind(j.Kind) {
		return 0, fmt.Errorf("directory: invalid migration kind %q", j.Kind)
	}
	sealedPass, err := d.wrapKey(wrapMigration, j.SourcePass)
	if err != nil {
		return 0, err
	}
	sealedTok, err := d.wrapKey(wrapMigrationOAuthToken, j.OAuthToken)
	if err != nil {
		return 0, err
	}
	authMode := normalizeJobAuthMode(j.AuthMode)
	phase := normalizeJobPhase(j.Phase)
	status := normalizeInitialJobStatus(j.Status)
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`INSERT INTO migration_jobs
		  (kind, status, phase, domain_id, endpoint_id, batch_id, target_email, source_host, source_port, source_tls,
		   source_verify, source_user, source_pass_enc, auth_mode, oauth_token_enc, source_path, options_json,
		   sync_interval_minutes, next_sync_at, last_sync_at, cutover_at, watermark_json, report_json,
		   total_items, copied_items, skipped_items, failed_items, folders_total, folders_done,
		   current_folder, error_summary, created_by, created_at, updated_at, started_at, finished_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0)`,
		j.Kind, status, phase, j.DomainID, j.EndpointID, j.BatchID, strings.TrimSpace(j.TargetEmail),
		strings.TrimSpace(j.SourceHost), j.SourcePort, strings.TrimSpace(j.SourceTLS),
		j.SourceVerify, strings.TrimSpace(j.SourceUser), sealedPass, authMode, sealedTok, strings.TrimSpace(j.SourcePath),
		j.OptionsJSON, j.SyncIntervalMinutes, j.NextSyncAt, j.CutoverAt, j.WatermarkJSON, j.ReportJSON,
		j.Progress.TotalItems, j.Progress.CopiedItems, j.Progress.SkippedItems,
		j.Progress.FailedItems, j.Progress.FoldersTotal, j.Progress.FoldersDone,
		capString(j.Progress.CurrentFolder, 255), capString(j.ErrorSummary, 1024),
		strings.TrimSpace(j.CreatedBy), now, now,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func normalizeJobAuthMode(raw string) string {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return MigrationAuthPassword
	}
	return v
}

func normalizeJobPhase(raw string) string {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return MigrationPhaseInitial
	}
	return v
}

func normalizeInitialJobStatus(raw string) string {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == MigrationStatusCutoverPending || v == MigrationStatusPaused {
		return v
	}
	return MigrationStatusPending
}

const migrationJobCols = `id, kind, status, phase, domain_id, endpoint_id, batch_id, target_email, source_host, source_port,
	source_tls, source_verify, source_user, source_pass_enc, auth_mode, oauth_token_enc, source_path, options_json,
	sync_interval_minutes, next_sync_at, last_sync_at, cutover_at, watermark_json, report_json,
	total_items, copied_items, skipped_items, failed_items, folders_total, folders_done,
	current_folder, error_summary, created_by, created_at, updated_at, started_at, finished_at`

type scannedJobSecrets struct {
	pass  string
	token string
}

func scanMigrationJobRow(sc interface{ Scan(...any) error }) (MigrationJob, scannedJobSecrets, error) {
	var j MigrationJob
	var sec scannedJobSecrets
	var tokNull, opts, wm, rep sql.NullString
	err := sc.Scan(
		&j.ID, &j.Kind, &j.Status, &j.Phase, &j.DomainID, &j.EndpointID, &j.BatchID, &j.TargetEmail, &j.SourceHost, &j.SourcePort,
		&j.SourceTLS, &j.SourceVerify, &j.SourceUser, &sec.pass, &j.AuthMode, &tokNull, &j.SourcePath, &opts,
		&j.SyncIntervalMinutes, &j.NextSyncAt, &j.LastSyncAt, &j.CutoverAt, &wm, &rep,
		&j.Progress.TotalItems, &j.Progress.CopiedItems, &j.Progress.SkippedItems,
		&j.Progress.FailedItems, &j.Progress.FoldersTotal, &j.Progress.FoldersDone,
		&j.Progress.CurrentFolder, &j.ErrorSummary, &j.CreatedBy, &j.CreatedAt, &j.UpdatedAt,
		&j.StartedAt, &j.FinishedAt,
	)
	if err != nil {
		return MigrationJob{}, scannedJobSecrets{}, err
	}
	sec.token = tokNull.String
	j.OptionsJSON = opts.String
	j.WatermarkJSON = wm.String
	j.ReportJSON = rep.String
	j.SourcePassSet = sec.pass != ""
	j.OAuthTokenSet = sec.token != ""
	return j, sec, nil
}

// GetMigrationJob reads one migration job with credentials redacted.
func (d *SQLDirectory) GetMigrationJob(id int64) (MigrationJob, bool, error) {
	row := d.db.QueryRow(`SELECT `+migrationJobCols+` FROM migration_jobs WHERE id = ?`, id)
	j, sec, err := scanMigrationJobRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return MigrationJob{}, false, nil
	}
	if err != nil || sec.pass == "" && sec.token == "" && j.ID == 0 {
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
		j, sec, sErr := scanMigrationJobRow(rows)
		if sErr != nil {
			return nil, sErr
		}
		if sec.pass != "" {
			j.SourcePassSet = true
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

// ClaimNextMigrationJob atomically claims the next pending or due delta/cutover job.
func (d *SQLDirectory) ClaimNextMigrationJob() (j MigrationJob, ok bool, err error) {
	now := time.Now().Unix()
	q := `SELECT ` + migrationJobCols + ` FROM migration_jobs
		WHERE status = ?
		   OR (status = ? AND next_sync_at > 0 AND next_sync_at <= ?)
		   OR (status IN (?, ?) AND cutover_at > 0 AND cutover_at <= ?)
		ORDER BY (status = ?) DESC, id
		LIMIT 1 FOR UPDATE`
	return d.claimMigrationJob(q,
		MigrationStatusPending,
		MigrationStatusSynced, now,
		MigrationStatusSynced, MigrationStatusCutoverPending, now,
		MigrationStatusCutoverPending,
	)
}

// ClaimNextMigrationJobForHomeserver atomically claims the next due job whose
// target account resides on nodeID.
func (d *SQLDirectory) ClaimNextMigrationJobForHomeserver(nodeID int) (j MigrationJob, ok bool, err error) {
	now := time.Now().Unix()
	q := `SELECT m.` + strings.ReplaceAll(migrationJobCols, ", ", ", m.") + `
		FROM migration_jobs m
		LEFT JOIN users u ON u.username = LOWER(m.target_email)
		WHERE COALESCE(u.homeserver, 0) = ?
		  AND (m.status = ?
		   OR (m.status = ? AND m.next_sync_at > 0 AND m.next_sync_at <= ?)
		   OR (m.status IN (?, ?) AND m.cutover_at > 0 AND m.cutover_at <= ?))
		ORDER BY (m.status = ?) DESC, m.id
		LIMIT 1 FOR UPDATE`
	return d.claimMigrationJob(q,
		nodeID,
		MigrationStatusPending,
		MigrationStatusSynced, now,
		MigrationStatusSynced, MigrationStatusCutoverPending, now,
		MigrationStatusCutoverPending,
	)
}

func (d *SQLDirectory) claimMigrationJob(query string, args ...any) (j MigrationJob, ok bool, err error) {
	tx, err := d.db.Begin()
	if err != nil {
		return MigrationJob{}, false, err
	}
	defer rollbackTx(tx, &err)

	row := tx.QueryRow(query, args...)
	var sec scannedJobSecrets
	j, sec, err = scanMigrationJobRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return MigrationJob{}, false, nil
	}
	if err != nil {
		return MigrationJob{}, false, err
	}
	if err = d.markMigrationClaimed(tx, &j, sec); err != nil {
		return MigrationJob{}, false, err
	}
	if err = tx.Commit(); err != nil {
		return MigrationJob{}, false, err
	}
	return j, true, nil
}

func resolveClaimPhase(j MigrationJob, now int64) string {
	if j.Status == MigrationStatusCutoverPending || (j.CutoverAt > 0 && j.CutoverAt <= now) {
		return MigrationPhaseCutover
	}
	if j.Status == MigrationStatusSynced {
		return MigrationPhaseDelta
	}
	if j.Phase != "" {
		return j.Phase
	}
	return MigrationPhaseInitial
}

func (d *SQLDirectory) markMigrationClaimed(tx *sql.Tx, j *MigrationJob, sec scannedJobSecrets) error {
	now := time.Now().Unix()
	nextPhase := resolveClaimPhase(*j, now)
	if err := execTxNoResult(tx,
		`UPDATE migration_jobs SET status = ?, phase = ?, started_at = IF(started_at=0, ?, started_at), updated_at = ? WHERE id = ?`,
		MigrationStatusRunning, nextPhase, now, now, j.ID,
	); err != nil {
		return err
	}
	j.Status = MigrationStatusRunning
	j.Phase = nextPhase
	j.UpdatedAt = now
	if j.StartedAt == 0 {
		j.StartedAt = now
	}
	return d.unwrapClaimedJobSecrets(j, sec)
}

func (d *SQLDirectory) unwrapClaimedJobSecrets(j *MigrationJob, sec scannedJobSecrets) error {
	if sec.pass != "" {
		plain, err := d.unwrapKey(wrapMigration, sec.pass)
		if err != nil {
			return err
		}
		j.SourcePass = plain.plain
	}
	if sec.token != "" {
		plain, err := d.unwrapKey(wrapMigrationOAuthToken, sec.token)
		if err != nil {
			return err
		}
		j.OAuthToken = plain.plain
	}
	return nil
}

// UpdateMigrationProgress saves incremental counters and folder status for a running job.
func (d *SQLDirectory) UpdateMigrationProgress(id int64, p MigrationProgress) error {
	return execDBNoResult(d.db,
		`UPDATE migration_jobs
		    SET total_items = ?, copied_items = ?, skipped_items = ?, failed_items = ?,
		        folders_total = ?, folders_done = ?, current_folder = ?, updated_at = ?
		  WHERE id = ?`,
		p.TotalItems, p.CopiedItems, p.SkippedItems, p.FailedItems,
		p.FoldersTotal, p.FoldersDone, capString(p.CurrentFolder, 255), time.Now().Unix(), id,
	)
}

// FinishMigrationJob marks a job terminal and wipes stored source credentials.
func (d *SQLDirectory) FinishMigrationJob(id int64, status string, p MigrationProgress, errSummary string) error {
	now := time.Now().Unix()
	return execDBNoResult(d.db,
		`UPDATE migration_jobs
		    SET status = ?, source_pass_enc = '', oauth_token_enc = '',
		        total_items = ?, copied_items = ?, skipped_items = ?, failed_items = ?,
		        folders_total = ?, folders_done = ?, current_folder = ?,
		        error_summary = ?, updated_at = ?, finished_at = ?
		  WHERE id = ?`,
		status, p.TotalItems, p.CopiedItems, p.SkippedItems, p.FailedItems,
		p.FoldersTotal, p.FoldersDone, capString(p.CurrentFolder, 255),
		capString(errSummary, 1024), now, now, id,
	)
}

// CancelMigrationJob cancels a pending/paused/synced job immediately (wiping secrets) or reports wasRunning.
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
	if status == MigrationStatusDone || status == MigrationStatusCompleted || status == MigrationStatusCancelled {
		return false, true, nil
	}
	now := time.Now().Unix()
	if err = execTxNoResult(tx,
		`UPDATE migration_jobs SET status = ?, source_pass_enc = '', oauth_token_enc = '', updated_at = ?, finished_at = ? WHERE id = ?`,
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
	if needsPasswordToResume(j, newPass) {
		return errors.New("directory: source password is required to resume finished/cancelled IMAP migration")
	}
	return nil
}

func needsPasswordToResume(j MigrationJob, newPass string) bool {
	if j.Kind != MigrationKindIMAPSync || j.EndpointID > 0 {
		return false
	}
	auth := normalizeJobAuthMode(j.AuthMode)
	if auth != MigrationAuthPassword {
		return newPass == "" && !j.OAuthTokenSet
	}
	return newPass == "" && !j.SourcePassSet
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
