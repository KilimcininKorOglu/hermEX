package directory

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// BackupTarget defines an off-site or local destination for scheduled backups.
type BackupTarget struct {
	ID                   int64  `json:"id"`
	Name                 string `json:"name"`
	Kind                 string `json:"kind"`
	Enabled              bool   `json:"enabled"`
	S3Endpoint           string `json:"s3_endpoint"`
	S3Region             string `json:"s3_region"`
	S3Bucket             string `json:"s3_bucket"`
	S3Prefix             string `json:"s3_prefix"`
	S3AccessKey          string `json:"-"`
	S3AccessKeySet       bool   `json:"s3_access_key_set"`
	S3SecretKey          string `json:"-"`
	S3SecretKeySet       bool   `json:"s3_secret_key_set"`
	S3PathStyle          bool   `json:"s3_path_style"`
	S3SSE                string `json:"s3_sse"`
	S3KMSKeyID           string `json:"s3_kms_key_id"`
	SFTPHost             string `json:"sftp_host"`
	SFTPPort             int    `json:"sftp_port"`
	SFTPUser             string `json:"sftp_user"`
	SFTPPath             string `json:"sftp_path"`
	SFTPHostKey          string `json:"sftp_host_key"`
	SFTPPrivateKey       string `json:"-"`
	SFTPPrivateKeySet    bool   `json:"sftp_private_key_set"`
	SFTPPassword         string `json:"-"`
	SFTPPasswordSet      bool   `json:"sftp_password_set"`
	LocalPath            string `json:"local_path"`
	AllowInternal        bool   `json:"allow_internal"`
	EncryptEnabled       bool   `json:"encrypt_enabled"`
	EncryptPassphrase    string `json:"-"`
	EncryptPassphraseSet bool   `json:"encrypt_passphrase_set"`
	LastTestOK           bool   `json:"last_test_ok"`
	LastTestError        string `json:"last_test_error"`
	LastTestedAt         int64  `json:"last_tested_at"`
	CreatedAt            int64  `json:"created_at"`
	UpdatedAt            int64  `json:"updated_at"`

	ClearS3AccessKey       bool `json:"-"`
	ClearS3SecretKey       bool `json:"-"`
	ClearSFTPPrivateKey    bool `json:"-"`
	ClearSFTPPassword      bool `json:"-"`
	ClearEncryptPassphrase bool `json:"-"`
}

// BackupPolicy defines what to back up, how often, and retention pruning rules.
type BackupPolicy struct {
	ID              int64  `json:"id"`
	Name            string `json:"name"`
	TargetID        int64  `json:"target_id"`
	Scope           string `json:"scope"`
	IncludeLogs     bool   `json:"include_logs"`
	Compression     string `json:"compression"`
	SchedulePreset  string `json:"schedule_preset"`
	CronExpr        string `json:"cron_expr"`
	Timezone        string `json:"timezone"`
	RetentionMode   string `json:"retention_mode"`
	RetainCount     int    `json:"retain_count"`
	RetainDays      int    `json:"retain_days"`
	GFSDaily        int    `json:"gfs_daily"`
	GFSWeekly       int    `json:"gfs_weekly"`
	GFSMonthly      int    `json:"gfs_monthly"`
	Enabled         bool   `json:"enabled"`
	NextRunAt       int64  `json:"next_run_at"`
	LastRunAt       int64  `json:"last_run_at"`
	LastStatus      string `json:"last_status"`
	LastError       string `json:"last_error"`
	DrillMode       string `json:"drill_mode"`
	DrillNextRunAt  int64  `json:"drill_next_run_at"`
	DrillLastRunAt  int64  `json:"drill_last_run_at"`
	DrillLastStatus string `json:"drill_last_status"`
	DrillLastError  string `json:"drill_last_error"`
	CreatedAt       int64  `json:"created_at"`
	UpdatedAt       int64  `json:"updated_at"`
}

// BackupRun records one scheduled or manual backup attempt and remote verification state.
type BackupRun struct {
	ID           int64  `json:"id"`
	PolicyID     int64  `json:"policy_id"`
	PolicyName   string `json:"policy_name"`
	TargetID     int64  `json:"target_id"`
	TargetName   string `json:"target_name"`
	Scope        string `json:"scope"`
	TriggerKind  string `json:"trigger_kind"`
	Status       string `json:"status"`
	ObjectKey    string `json:"object_key"`
	ManifestKey  string `json:"manifest_key"`
	SHA256       string `json:"sha256"`
	SizeBytes    int64  `json:"size_bytes"`
	Encrypted    bool   `json:"encrypted"`
	Compression  string `json:"compression"`
	VerifiedAt   int64  `json:"verified_at"`
	VerifyOK     bool   `json:"verify_ok"`
	VerifyError  string `json:"verify_error"`
	ErrorMessage string `json:"error_message"`
	StartedAt    int64  `json:"started_at"`
	FinishedAt   int64  `json:"finished_at"`
	PrunedAt     int64  `json:"pruned_at"`
}

// BackupRunFilter filters backup execution history queries.
type BackupRunFilter struct {
	PolicyID int64
	Status   string
	Limit    int
}

// BackupRestoreDrill records one isolated verification drill against a backup artifact.
type BackupRestoreDrill struct {
	ID                   int64  `json:"id"`
	RunID                int64  `json:"run_id"`
	PolicyID             int64  `json:"policy_id"`
	PolicyName           string `json:"policy_name"`
	TargetID             int64  `json:"target_id"`
	TargetName           string `json:"target_name"`
	Scope                string `json:"scope"`
	TriggerKind          string `json:"trigger_kind"`
	Status               string `json:"status"`
	DBChecked            bool   `json:"db_checked"`
	DBTablesVerified     int    `json:"db_tables_verified"`
	DBRowsVerified       int64  `json:"db_rows_verified"`
	MailboxesChecked     int    `json:"mailboxes_checked"`
	MailboxesPassed      int    `json:"mailboxes_passed"`
	FoldersChecked       int    `json:"folders_checked"`
	ItemsChecked         int    `json:"items_checked"`
	CalendarItemsChecked int    `json:"calendar_items_checked"`
	DurationMs           int64  `json:"duration_ms"`
	SummaryJSON          string `json:"summary_json"`
	ErrorMessage         string `json:"error_message"`
	StartedAt            int64  `json:"started_at"`
	FinishedAt           int64  `json:"finished_at"`
}

// BackupDrillFilter filters restore drill history queries.
type BackupDrillFilter struct {
	PolicyID int64
	RunID    int64
	Status   string
	Limit    int
}

// BackupItemRestore records one granular item or folder restore execution.
type BackupItemRestore struct {
	ID                int64  `json:"id"`
	RunID             int64  `json:"run_id"`
	SourceMailbox     string `json:"source_mailbox"`
	TargetMailbox     string `json:"target_mailbox"`
	RestoreMode       string `json:"restore_mode"`
	DestinationMode   string `json:"destination_mode"`
	DestinationFolder string `json:"destination_folder"`
	RequestedCount    int    `json:"requested_count"`
	RestoredCount     int    `json:"restored_count"`
	SkippedCount      int    `json:"skipped_count"`
	FailedCount       int    `json:"failed_count"`
	Actor             string `json:"actor"`
	Status            string `json:"status"`
	ErrorMessage      string `json:"error_message"`
	CreatedAt         int64  `json:"created_at"`
}

// BackupItemRestoreFilter filters granular restore history queries.
type BackupItemRestoreFilter struct {
	RunID         int64
	TargetMailbox string
	Limit         int
}

// BackupStats summarizes backup health for Prometheus gauges and alert evaluation.
type BackupStats struct {
	TargetsTotal         int64
	TargetsEnabled       int64
	PoliciesTotal        int64
	PoliciesEnabled      int64
	LastSuccessAt        int64
	LastFinishedAt       int64
	LastFinishedStatus   string
	LastSuccessSizeBytes int64
	LastDrillAt          int64
	LastDrillStatus      string
	LastDrillDurationMs  int64
}

type wrappedTargetSecrets struct {
	s3Access string
	s3Secret string
	sftpKey  string
	sftpPass string
	encPass  string
}

const backupTargetSelectCols = `id, name, kind, enabled,
	s3_endpoint, s3_region, s3_bucket, s3_prefix, s3_access_key_enc, s3_secret_key_enc,
	s3_path_style, s3_sse, s3_kms_key_id,
	sftp_host, sftp_port, sftp_user, sftp_path, sftp_host_key, sftp_private_key_enc, sftp_password_enc,
	local_path, allow_internal, encrypt_enabled, encrypt_passphrase_enc,
	last_test_ok, last_test_error, last_tested_at, created_at, updated_at`

const backupPolicySelectCols = `id, name, target_id, scope, include_logs, compression,
	schedule_preset, cron_expr, timezone, retention_mode,
	retain_count, retain_days, gfs_daily, gfs_weekly, gfs_monthly,
	enabled, next_run_at, last_run_at, last_status, last_error,
	drill_mode, drill_next_run_at, drill_last_run_at, drill_last_status, drill_last_error,
	created_at, updated_at`

const backupDrillSelectCols = `id, run_id, policy_id, policy_name, target_id, target_name, scope, trigger_kind, status,
	db_checked, db_tables_verified, db_rows_verified,
	mailboxes_checked, mailboxes_passed, folders_checked, items_checked, calendar_items_checked,
	duration_ms, summary_json, error_message, started_at, finished_at`

const backupItemRestoreSelectCols = `id, run_id, source_mailbox, target_mailbox, restore_mode,
	destination_mode, destination_folder, requested_count, restored_count, skipped_count, failed_count,
	actor, status, error_message, created_at`

const backupRunSelectCols = `id, policy_id, policy_name, target_id, target_name, scope, trigger_kind, status,
	object_key, manifest_key, sha256, size_bytes, encrypted, compression,
	verified_at, verify_ok, verify_error, error_message, started_at, finished_at, pruned_at`

func normalizeBackupTarget(t BackupTarget) (BackupTarget, error) {
	t.Name = strings.TrimSpace(t.Name)
	t.Kind = strings.ToLower(strings.TrimSpace(t.Kind))
	t.S3Endpoint = strings.TrimSpace(t.S3Endpoint)
	t.S3Region = strings.TrimSpace(t.S3Region)
	t.S3Bucket = strings.TrimSpace(t.S3Bucket)
	t.S3Prefix = strings.Trim(strings.TrimSpace(t.S3Prefix), "/")
	t.S3SSE = strings.TrimSpace(t.S3SSE)
	t.S3KMSKeyID = strings.TrimSpace(t.S3KMSKeyID)
	t.SFTPHost = strings.TrimSpace(t.SFTPHost)
	t.SFTPUser = strings.TrimSpace(t.SFTPUser)
	t.SFTPPath = strings.TrimSpace(t.SFTPPath)
	t.SFTPHostKey = strings.TrimSpace(t.SFTPHostKey)
	t.LocalPath = strings.TrimSpace(t.LocalPath)
	if t.SFTPPort <= 0 {
		t.SFTPPort = 22
	}
	if t.Name == "" || t.Kind == "" {
		return t, errors.New("directory: backup target name and kind are required")
	}
	return t, nil
}

func (d *SQLDirectory) wrapBackupTargetSecrets(t BackupTarget) (wrappedTargetSecrets, error) {
	var out wrappedTargetSecrets
	var err error
	if out.s3Access, err = d.wrapKey(wrapBackupS3AccessKey, t.S3AccessKey); err != nil {
		return out, err
	}
	if out.s3Secret, err = d.wrapKey(wrapBackupS3SecretKey, t.S3SecretKey); err != nil {
		return out, err
	}
	if out.sftpKey, err = d.wrapKey(wrapBackupSFTPKey, t.SFTPPrivateKey); err != nil {
		return out, err
	}
	if out.sftpPass, err = d.wrapKey(wrapBackupSFTPPass, t.SFTPPassword); err != nil {
		return out, err
	}
	out.encPass, err = d.wrapKey(wrapBackupEncryptPass, t.EncryptPassphrase)
	return out, err
}

func (d *SQLDirectory) unwrapBackupTargetSecrets(t *BackupTarget, raw wrappedTargetSecrets) error {
	a, err := d.unwrapKey(wrapBackupS3AccessKey, raw.s3Access)
	if err != nil {
		return err
	}
	s, err := d.unwrapKey(wrapBackupS3SecretKey, raw.s3Secret)
	if err != nil {
		return err
	}
	k, err := d.unwrapKey(wrapBackupSFTPKey, raw.sftpKey)
	if err != nil {
		return err
	}
	p, err := d.unwrapKey(wrapBackupSFTPPass, raw.sftpPass)
	if err != nil {
		return err
	}
	e, err := d.unwrapKey(wrapBackupEncryptPass, raw.encPass)
	if err != nil {
		return err
	}
	t.S3AccessKey, t.S3AccessKeySet = a.plain, a.plain != ""
	t.S3SecretKey, t.S3SecretKeySet = s.plain, s.plain != ""
	t.SFTPPrivateKey, t.SFTPPrivateKeySet = k.plain, k.plain != ""
	t.SFTPPassword, t.SFTPPasswordSet = p.plain, p.plain != ""
	t.EncryptPassphrase, t.EncryptPassphraseSet = e.plain, e.plain != ""
	return nil
}

func (d *SQLDirectory) scanBackupTarget(row interface{ Scan(...any) error }) (BackupTarget, error) {
	var t BackupTarget
	var raw wrappedTargetSecrets
	var enabled, pathStyle, allowInt, encEn, testOK int
	err := row.Scan(
		&t.ID, &t.Name, &t.Kind, &enabled,
		&t.S3Endpoint, &t.S3Region, &t.S3Bucket, &t.S3Prefix, &raw.s3Access, &raw.s3Secret,
		&pathStyle, &t.S3SSE, &t.S3KMSKeyID,
		&t.SFTPHost, &t.SFTPPort, &t.SFTPUser, &t.SFTPPath, &t.SFTPHostKey, &raw.sftpKey, &raw.sftpPass,
		&t.LocalPath, &allowInt, &encEn, &raw.encPass,
		&testOK, &t.LastTestError, &t.LastTestedAt, &t.CreatedAt, &t.UpdatedAt,
	)
	if err != nil {
		return BackupTarget{}, err
	}
	t.Enabled = enabled != 0
	t.S3PathStyle = pathStyle != 0
	t.AllowInternal = allowInt != 0
	t.EncryptEnabled = encEn != 0
	t.LastTestOK = testOK != 0
	if err := d.unwrapBackupTargetSecrets(&t, raw); err != nil {
		return BackupTarget{}, err
	}
	return t, nil
}

// ListBackupTargets returns all configured backup targets ordered by name.
func (d *SQLDirectory) ListBackupTargets() ([]BackupTarget, error) {
	return queryRows(d.db, `SELECT `+backupTargetSelectCols+` FROM backup_targets ORDER BY name, id`, nil, func(rows *sql.Rows) (BackupTarget, error) {
		return d.scanBackupTarget(rows)
	})
}

// GetBackupTarget loads a single backup target by ID.
func (d *SQLDirectory) GetBackupTarget(id int64) (BackupTarget, bool, error) {
	row := d.db.QueryRow(`SELECT `+backupTargetSelectCols+` FROM backup_targets WHERE id = ?`, id)
	t, err := d.scanBackupTarget(row)
	if errors.Is(err, sql.ErrNoRows) {
		return BackupTarget{}, false, nil
	}
	if err != nil {
		return BackupTarget{}, false, err
	}
	return t, true, nil
}

// CreateBackupTarget stores a new backup target with encrypted secrets at rest.
func (d *SQLDirectory) CreateBackupTarget(t BackupTarget) (int64, error) {
	clean, err := normalizeBackupTarget(t)
	if err != nil {
		return 0, err
	}
	wrapped, err := d.wrapBackupTargetSecrets(clean)
	if err != nil {
		return 0, err
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`INSERT INTO backup_targets (
			name, kind, enabled,
			s3_endpoint, s3_region, s3_bucket, s3_prefix, s3_access_key_enc, s3_secret_key_enc,
			s3_path_style, s3_sse, s3_kms_key_id,
			sftp_host, sftp_port, sftp_user, sftp_path, sftp_host_key, sftp_private_key_enc, sftp_password_enc,
			local_path, allow_internal, encrypt_enabled, encrypt_passphrase_enc,
			last_test_ok, last_test_error, last_tested_at, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, '', 0, ?, ?)`,
		clean.Name, clean.Kind, boolInt(clean.Enabled),
		clean.S3Endpoint, clean.S3Region, clean.S3Bucket, clean.S3Prefix, wrapped.s3Access, wrapped.s3Secret,
		boolInt(clean.S3PathStyle), clean.S3SSE, clean.S3KMSKeyID,
		clean.SFTPHost, clean.SFTPPort, clean.SFTPUser, clean.SFTPPath, clean.SFTPHostKey, wrapped.sftpKey, wrapped.sftpPass,
		clean.LocalPath, boolInt(clean.AllowInternal), boolInt(clean.EncryptEnabled), wrapped.encPass,
		now, now,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func mergeTargetSecret(next, cur string, clear bool) string {
	if clear {
		return ""
	}
	if next != "" {
		return next
	}
	return cur
}

func mergeBackupTargetSecrets(clean *BackupTarget, cur BackupTarget) {
	clean.S3AccessKey = mergeTargetSecret(clean.S3AccessKey, cur.S3AccessKey, clean.ClearS3AccessKey)
	clean.S3SecretKey = mergeTargetSecret(clean.S3SecretKey, cur.S3SecretKey, clean.ClearS3SecretKey)
	clean.SFTPPrivateKey = mergeTargetSecret(clean.SFTPPrivateKey, cur.SFTPPrivateKey, clean.ClearSFTPPrivateKey)
	clean.SFTPPassword = mergeTargetSecret(clean.SFTPPassword, cur.SFTPPassword, clean.ClearSFTPPassword)
	clean.EncryptPassphrase = mergeTargetSecret(clean.EncryptPassphrase, cur.EncryptPassphrase, clean.ClearEncryptPassphrase)
}

// UpdateBackupTarget updates an existing backup target while preserving empty secrets unless cleared.
func (d *SQLDirectory) UpdateBackupTarget(t BackupTarget) (bool, error) {
	clean, err := normalizeBackupTarget(t)
	if err != nil {
		return false, err
	}
	cur, found, err := d.GetBackupTarget(clean.ID)
	if err != nil || !found {
		return false, err
	}
	mergeBackupTargetSecrets(&clean, cur)
	wrapped, err := d.wrapBackupTargetSecrets(clean)
	if err != nil {
		return false, err
	}
	return execRowsAffected(d.db,
		`UPDATE backup_targets SET
			name=?, kind=?, enabled=?,
			s3_endpoint=?, s3_region=?, s3_bucket=?, s3_prefix=?, s3_access_key_enc=?, s3_secret_key_enc=?,
			s3_path_style=?, s3_sse=?, s3_kms_key_id=?,
			sftp_host=?, sftp_port=?, sftp_user=?, sftp_path=?, sftp_host_key=?, sftp_private_key_enc=?, sftp_password_enc=?,
			local_path=?, allow_internal=?, encrypt_enabled=?, encrypt_passphrase_enc=?,
			updated_at=?
		 WHERE id=?`,
		clean.Name, clean.Kind, boolInt(clean.Enabled),
		clean.S3Endpoint, clean.S3Region, clean.S3Bucket, clean.S3Prefix, wrapped.s3Access, wrapped.s3Secret,
		boolInt(clean.S3PathStyle), clean.S3SSE, clean.S3KMSKeyID,
		clean.SFTPHost, clean.SFTPPort, clean.SFTPUser, clean.SFTPPath, clean.SFTPHostKey, wrapped.sftpKey, wrapped.sftpPass,
		clean.LocalPath, boolInt(clean.AllowInternal), boolInt(clean.EncryptEnabled), wrapped.encPass,
		time.Now().Unix(), clean.ID,
	)
}

// UpdateBackupTargetTestStatus records the latest connectivity check outcome.
func (d *SQLDirectory) UpdateBackupTargetTestStatus(id int64, ok bool, errMsg string, testedAt int64) error {
	return execNoRes(d.db, context.Background(),
		`UPDATE backup_targets SET last_test_ok=?, last_test_error=?, last_tested_at=? WHERE id=?`,
		boolInt(ok), truncateErr(errMsg, 500), testedAt, id)
}

// DeleteBackupTarget removes a backup target when no backup policy references it.
func (d *SQLDirectory) DeleteBackupTarget(id int64) (bool, error) {
	return execRowsAffected(d.db, `DELETE FROM backup_targets WHERE id = ?`, id)
}

func normalizeBackupPolicy(p BackupPolicy) (BackupPolicy, error) {
	p.Name = strings.TrimSpace(p.Name)
	p.Scope = strings.ToLower(strings.TrimSpace(p.Scope))
	p.Compression = strings.ToLower(strings.TrimSpace(p.Compression))
	p.SchedulePreset = strings.ToLower(strings.TrimSpace(p.SchedulePreset))
	p.CronExpr = strings.TrimSpace(p.CronExpr)
	p.Timezone = strings.TrimSpace(p.Timezone)
	p.RetentionMode = strings.ToLower(strings.TrimSpace(p.RetentionMode))
	p.DrillMode = strings.ToLower(strings.TrimSpace(p.DrillMode))
	if p.Name == "" || p.TargetID <= 0 {
		return p, errors.New("directory: backup policy name and target_id are required")
	}
	applyPolicyDefaults(&p)
	return p, nil
}

func applyPolicyDefaults(p *BackupPolicy) {
	if p.Scope == "" {
		p.Scope = "full"
	}
	if p.Compression == "" {
		p.Compression = "zstd"
	}
	if p.SchedulePreset == "" {
		p.SchedulePreset = "daily"
	}
	if p.Timezone == "" {
		p.Timezone = "UTC"
	}
	if p.RetentionMode == "" {
		p.RetentionMode = "count_days"
	}
	if p.DrillMode == "" {
		p.DrillMode = "disabled"
	}
}

func scanBackupPolicy(row interface{ Scan(...any) error }) (BackupPolicy, error) {
	var p BackupPolicy
	var incLogs, en int
	err := row.Scan(
		&p.ID, &p.Name, &p.TargetID, &p.Scope, &incLogs, &p.Compression,
		&p.SchedulePreset, &p.CronExpr, &p.Timezone, &p.RetentionMode,
		&p.RetainCount, &p.RetainDays, &p.GFSDaily, &p.GFSWeekly, &p.GFSMonthly,
		&en, &p.NextRunAt, &p.LastRunAt, &p.LastStatus, &p.LastError,
		&p.DrillMode, &p.DrillNextRunAt, &p.DrillLastRunAt, &p.DrillLastStatus, &p.DrillLastError,
		&p.CreatedAt, &p.UpdatedAt,
	)
	if err != nil {
		return BackupPolicy{}, err
	}
	p.IncludeLogs = incLogs != 0
	p.Enabled = en != 0
	return p, nil
}

// ListBackupPolicies lists all configured backup policies sorted by name.
func (d *SQLDirectory) ListBackupPolicies() ([]BackupPolicy, error) {
	return queryRows(d.db, `SELECT `+backupPolicySelectCols+` FROM backup_policies ORDER BY name, id`, nil, func(rows *sql.Rows) (BackupPolicy, error) {
		return scanBackupPolicy(rows)
	})
}

// GetBackupPolicy loads one backup policy by ID.
func (d *SQLDirectory) GetBackupPolicy(id int64) (BackupPolicy, bool, error) {
	row := d.db.QueryRow(`SELECT `+backupPolicySelectCols+` FROM backup_policies WHERE id = ?`, id)
	p, err := scanBackupPolicy(row)
	if errors.Is(err, sql.ErrNoRows) {
		return BackupPolicy{}, false, nil
	}
	if err != nil {
		return BackupPolicy{}, false, err
	}
	return p, true, nil
}

// CreateBackupPolicy creates a scheduled backup policy bound to an existing target.
func (d *SQLDirectory) CreateBackupPolicy(p BackupPolicy) (int64, error) {
	clean, err := normalizeBackupPolicy(p)
	if err != nil {
		return 0, err
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`INSERT INTO backup_policies (
			name, target_id, scope, include_logs, compression,
			schedule_preset, cron_expr, timezone, retention_mode,
			retain_count, retain_days, gfs_daily, gfs_weekly, gfs_monthly,
			enabled, next_run_at, last_run_at, last_status, last_error,
			drill_mode, drill_next_run_at, drill_last_run_at, drill_last_status, drill_last_error,
			created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, '', '', ?, ?, 0, '', '', ?, ?)`,
		clean.Name, clean.TargetID, clean.Scope, boolInt(clean.IncludeLogs), clean.Compression,
		clean.SchedulePreset, clean.CronExpr, clean.Timezone, clean.RetentionMode,
		clean.RetainCount, clean.RetainDays, clean.GFSDaily, clean.GFSWeekly, clean.GFSMonthly,
		boolInt(clean.Enabled), clean.NextRunAt, clean.DrillMode, clean.DrillNextRunAt, now, now,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateBackupPolicy updates policy schedule, scope, drill mode, and retention configuration.
func (d *SQLDirectory) UpdateBackupPolicy(p BackupPolicy) (bool, error) {
	clean, err := normalizeBackupPolicy(p)
	if err != nil {
		return false, err
	}
	return execRowsAffected(d.db,
		`UPDATE backup_policies SET
			name=?, target_id=?, scope=?, include_logs=?, compression=?,
			schedule_preset=?, cron_expr=?, timezone=?, retention_mode=?,
			retain_count=?, retain_days=?, gfs_daily=?, gfs_weekly=?, gfs_monthly=?,
			enabled=?, next_run_at=?, drill_mode=?, drill_next_run_at=?, updated_at=?
		 WHERE id=?`,
		clean.Name, clean.TargetID, clean.Scope, boolInt(clean.IncludeLogs), clean.Compression,
		clean.SchedulePreset, clean.CronExpr, clean.Timezone, clean.RetentionMode,
		clean.RetainCount, clean.RetainDays, clean.GFSDaily, clean.GFSWeekly, clean.GFSMonthly,
		boolInt(clean.Enabled), clean.NextRunAt, clean.DrillMode, clean.DrillNextRunAt, time.Now().Unix(), clean.ID,
	)
}

// UpdateBackupPolicyDrillState advances drill_next_run_at and last drill outcome fields.
func (d *SQLDirectory) UpdateBackupPolicyDrillState(id, nextRunAt, lastRunAt int64, status, errMsg string) error {
	return execNoRes(d.db, context.Background(),
		`UPDATE backup_policies SET drill_next_run_at=?, drill_last_run_at=?, drill_last_status=?, drill_last_error=?, updated_at=? WHERE id=?`,
		nextRunAt, lastRunAt, status, truncateErr(errMsg, 500), time.Now().Unix(), id)
}

// UpdateBackupPolicyScheduleState advances next_run_at and last run outcome fields.
func (d *SQLDirectory) UpdateBackupPolicyScheduleState(id, nextRunAt, lastRunAt int64, status, errMsg string) error {
	return execNoRes(d.db, context.Background(),
		`UPDATE backup_policies SET next_run_at=?, last_run_at=?, last_status=?, last_error=?, updated_at=? WHERE id=?`,
		nextRunAt, lastRunAt, status, truncateErr(errMsg, 500), time.Now().Unix(), id)
}

// DeleteBackupPolicy deletes a backup policy and cascades its run history rows.
func (d *SQLDirectory) DeleteBackupPolicy(id int64) (bool, error) {
	return execRowsAffected(d.db, `DELETE FROM backup_policies WHERE id = ?`, id)
}

func scanBackupRun(row interface{ Scan(...any) error }) (BackupRun, error) {
	var r BackupRun
	var enc, verOK int
	err := row.Scan(
		&r.ID, &r.PolicyID, &r.PolicyName, &r.TargetID, &r.TargetName, &r.Scope, &r.TriggerKind, &r.Status,
		&r.ObjectKey, &r.ManifestKey, &r.SHA256, &r.SizeBytes, &enc, &r.Compression,
		&r.VerifiedAt, &verOK, &r.VerifyError, &r.ErrorMessage, &r.StartedAt, &r.FinishedAt, &r.PrunedAt,
	)
	if err != nil {
		return BackupRun{}, err
	}
	r.Encrypted = enc != 0
	r.VerifyOK = verOK != 0
	return r, nil
}

// InsertBackupRun records the start of a backup execution in backup_runs.
func (d *SQLDirectory) InsertBackupRun(r BackupRun) (int64, error) {
	res, err := d.db.Exec(
		`INSERT INTO backup_runs (
			policy_id, policy_name, target_id, target_name, scope, trigger_kind, status,
			encrypted, compression, started_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.PolicyID, r.PolicyName, r.TargetID, r.TargetName, r.Scope, r.TriggerKind, r.Status,
		boolInt(r.Encrypted), r.Compression, r.StartedAt,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// FinishBackupRun updates a run record upon completion or failure.
func (d *SQLDirectory) FinishBackupRun(r BackupRun) error {
	return execNoRes(d.db, context.Background(),
		`UPDATE backup_runs SET
			status=?, object_key=?, manifest_key=?, sha256=?, size_bytes=?,
			verified_at=?, verify_ok=?, verify_error=?, error_message=?, finished_at=?
		 WHERE id=?`,
		r.Status, r.ObjectKey, r.ManifestKey, r.SHA256, r.SizeBytes,
		r.VerifiedAt, boolInt(r.VerifyOK), truncateErr(r.VerifyError, 500),
		truncateErr(r.ErrorMessage, 500), r.FinishedAt, r.ID,
	)
}

// MarkBackupRunVerified updates verification timestamp and status for an existing run.
func (d *SQLDirectory) MarkBackupRunVerified(id, verifiedAt int64, ok bool, errMsg string) error {
	return execNoRes(d.db, context.Background(),
		`UPDATE backup_runs SET verified_at=?, verify_ok=?, verify_error=? WHERE id=?`,
		verifiedAt, boolInt(ok), truncateErr(errMsg, 500), id)
}

// MarkBackupRunsPruned marks the given run IDs as pruned at prunedAt.
func (d *SQLDirectory) MarkBackupRunsPruned(ids []int64, prunedAt int64) error {
	for _, id := range ids {
		if err := execNoRes(d.db, context.Background(),
			`UPDATE backup_runs SET status='pruned', pruned_at=? WHERE id=?`, prunedAt, id); err != nil {
			return err
		}
	}
	return nil
}

// MarkStaleBackupRunsFailed clears stale 'running' rows left by a prior crash on startup.
func (d *SQLDirectory) MarkStaleBackupRunsFailed(finishedAt int64) (int64, error) {
	res, err := d.db.Exec(
		`UPDATE backup_runs SET status='failed', error_message='interrupted by admin restart', finished_at=? WHERE status='running'`,
		finishedAt)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ListBackupRuns returns backup runs matching optional policy/status filters newest first.
func (d *SQLDirectory) ListBackupRuns(f BackupRunFilter) ([]BackupRun, error) {
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	query, args := buildBackupRunsQuery(f, limit)
	return queryRows(d.db, query, args, func(rows *sql.Rows) (BackupRun, error) {
		return scanBackupRun(rows)
	})
}

func buildBackupRunsQuery(f BackupRunFilter, limit int) (string, []any) {
	var conds []string
	var args []any
	if f.PolicyID > 0 {
		conds = append(conds, `policy_id = ?`)
		args = append(args, f.PolicyID)
	}
	if strings.TrimSpace(f.Status) != "" {
		conds = append(conds, `status = ?`)
		args = append(args, strings.TrimSpace(f.Status))
	}
	where := ""
	if len(conds) > 0 {
		where = ` WHERE ` + strings.Join(conds, ` AND `)
	}
	args = append(args, limit)
	return `SELECT ` + backupRunSelectCols + ` FROM backup_runs` + where + ` ORDER BY id DESC LIMIT ?`, args
}

// GetBackupRun loads one backup run by ID.
func (d *SQLDirectory) GetBackupRun(id int64) (BackupRun, bool, error) {
	row := d.db.QueryRow(`SELECT `+backupRunSelectCols+` FROM backup_runs WHERE id = ?`, id)
	r, err := scanBackupRun(row)
	if errors.Is(err, sql.ErrNoRows) {
		return BackupRun{}, false, nil
	}
	if err != nil {
		return BackupRun{}, false, err
	}
	return r, true, nil
}

// CountFailedBackupRunsSince counts failed backup runs finished at or after sinceUnix.
func (d *SQLDirectory) CountFailedBackupRunsSince(sinceUnix int64) (int64, error) {
	var n int64
	err := d.db.QueryRow(`SELECT COUNT(*) FROM backup_runs WHERE status = 'failed' AND finished_at >= ?`, sinceUnix).Scan(&n)
	return n, err
}

// GetBackupStats collects aggregate backup metrics for Prometheus and alerts.
func (d *SQLDirectory) GetBackupStats() (BackupStats, error) {
	var st BackupStats
	if err := d.db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(enabled), 0) FROM backup_targets`).Scan(&st.TargetsTotal, &st.TargetsEnabled); err != nil {
		return st, err
	}
	if err := d.db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(enabled), 0) FROM backup_policies`).Scan(&st.PoliciesTotal, &st.PoliciesEnabled); err != nil {
		return st, err
	}
	if err := d.fillLastBackupRunStats(&st); err != nil {
		return st, err
	}
	return st, nil
}

func (d *SQLDirectory) fillLastBackupRunStats(st *BackupStats) error {
	row := d.db.QueryRow(`SELECT finished_at, size_bytes FROM backup_runs WHERE status IN ('succeeded', 'pruned') AND finished_at > 0 ORDER BY finished_at DESC LIMIT 1`)
	err := row.Scan(&st.LastSuccessAt, &st.LastSuccessSizeBytes)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	row2 := d.db.QueryRow(`SELECT status, finished_at FROM backup_runs WHERE finished_at > 0 ORDER BY finished_at DESC LIMIT 1`)
	err = row2.Scan(&st.LastFinishedStatus, &st.LastFinishedAt)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	row3 := d.db.QueryRow(`SELECT finished_at, status, duration_ms FROM backup_restore_drills WHERE finished_at > 0 ORDER BY finished_at DESC, id DESC LIMIT 1`)
	err = row3.Scan(&st.LastDrillAt, &st.LastDrillStatus, &st.LastDrillDurationMs)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	return nil
}

func scanBackupRestoreDrill(row interface{ Scan(...any) error }) (BackupRestoreDrill, error) {
	var dr BackupRestoreDrill
	var dbChecked int
	err := row.Scan(
		&dr.ID, &dr.RunID, &dr.PolicyID, &dr.PolicyName, &dr.TargetID, &dr.TargetName, &dr.Scope, &dr.TriggerKind, &dr.Status,
		&dbChecked, &dr.DBTablesVerified, &dr.DBRowsVerified,
		&dr.MailboxesChecked, &dr.MailboxesPassed, &dr.FoldersChecked, &dr.ItemsChecked, &dr.CalendarItemsChecked,
		&dr.DurationMs, &dr.SummaryJSON, &dr.ErrorMessage, &dr.StartedAt, &dr.FinishedAt,
	)
	if err != nil {
		return BackupRestoreDrill{}, err
	}
	dr.DBChecked = dbChecked != 0
	return dr, nil
}

// InsertBackupRestoreDrill records the start of an isolated backup restore drill.
func (d *SQLDirectory) InsertBackupRestoreDrill(dr BackupRestoreDrill) (int64, error) {
	summary := strings.TrimSpace(dr.SummaryJSON)
	if summary == "" {
		summary = "{}"
	}
	res, err := d.db.Exec(
		`INSERT INTO backup_restore_drills (
			run_id, policy_id, policy_name, target_id, target_name, scope, trigger_kind, status,
			summary_json, started_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		dr.RunID, dr.PolicyID, dr.PolicyName, dr.TargetID, dr.TargetName, dr.Scope, dr.TriggerKind, dr.Status,
		summary, dr.StartedAt,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// FinishBackupRestoreDrill records final verification counters and status for a drill.
func (d *SQLDirectory) FinishBackupRestoreDrill(dr BackupRestoreDrill) error {
	summary := strings.TrimSpace(dr.SummaryJSON)
	if summary == "" {
		summary = "{}"
	}
	return execNoRes(d.db, context.Background(),
		`UPDATE backup_restore_drills SET
			status=?, db_checked=?, db_tables_verified=?, db_rows_verified=?,
			mailboxes_checked=?, mailboxes_passed=?, folders_checked=?, items_checked=?, calendar_items_checked=?,
			duration_ms=?, summary_json=?, error_message=?, finished_at=?
		 WHERE id=?`,
		dr.Status, boolInt(dr.DBChecked), dr.DBTablesVerified, dr.DBRowsVerified,
		dr.MailboxesChecked, dr.MailboxesPassed, dr.FoldersChecked, dr.ItemsChecked, dr.CalendarItemsChecked,
		dr.DurationMs, summary, truncateErr(dr.ErrorMessage, 500), dr.FinishedAt, dr.ID,
	)
}

// MarkStaleBackupDrillsFailed closes any 'running' drills abandoned by a restart.
func (d *SQLDirectory) MarkStaleBackupDrillsFailed(finishedAt int64) (int64, error) {
	res, err := d.db.Exec(
		`UPDATE backup_restore_drills SET status='failed', error_message='interrupted by admin restart', finished_at=? WHERE status='running'`,
		finishedAt)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ListBackupRestoreDrills returns restore drills matching optional filters newest first.
func (d *SQLDirectory) ListBackupRestoreDrills(f BackupDrillFilter) ([]BackupRestoreDrill, error) {
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	query, args := buildBackupDrillsQuery(f, limit)
	return queryRows(d.db, query, args, func(rows *sql.Rows) (BackupRestoreDrill, error) {
		return scanBackupRestoreDrill(rows)
	})
}

func buildBackupDrillsQuery(f BackupDrillFilter, limit int) (string, []any) {
	var conds []string
	var args []any
	if f.PolicyID > 0 {
		conds = append(conds, `policy_id = ?`)
		args = append(args, f.PolicyID)
	}
	if f.RunID > 0 {
		conds = append(conds, `run_id = ?`)
		args = append(args, f.RunID)
	}
	if strings.TrimSpace(f.Status) != "" {
		conds = append(conds, `status = ?`)
		args = append(args, strings.TrimSpace(f.Status))
	}
	where := ""
	if len(conds) > 0 {
		where = ` WHERE ` + strings.Join(conds, ` AND `)
	}
	args = append(args, limit)
	return `SELECT ` + backupDrillSelectCols + ` FROM backup_restore_drills` + where + ` ORDER BY id DESC LIMIT ?`, args
}

// GetBackupRestoreDrill loads a single restore drill by ID.
func (d *SQLDirectory) GetBackupRestoreDrill(id int64) (BackupRestoreDrill, bool, error) {
	row := d.db.QueryRow(`SELECT `+backupDrillSelectCols+` FROM backup_restore_drills WHERE id = ?`, id)
	dr, err := scanBackupRestoreDrill(row)
	if errors.Is(err, sql.ErrNoRows) {
		return BackupRestoreDrill{}, false, nil
	}
	if err != nil {
		return BackupRestoreDrill{}, false, err
	}
	return dr, true, nil
}

// CountFailedBackupDrillsSince counts failed restore drills finished at or after sinceUnix.
func (d *SQLDirectory) CountFailedBackupDrillsSince(sinceUnix int64) (int64, error) {
	var n int64
	err := d.db.QueryRow(`SELECT COUNT(*) FROM backup_restore_drills WHERE status = 'failed' AND finished_at >= ?`, sinceUnix).Scan(&n)
	return n, err
}

func scanBackupItemRestore(row interface{ Scan(...any) error }) (BackupItemRestore, error) {
	var rec BackupItemRestore
	err := row.Scan(
		&rec.ID, &rec.RunID, &rec.SourceMailbox, &rec.TargetMailbox, &rec.RestoreMode,
		&rec.DestinationMode, &rec.DestinationFolder, &rec.RequestedCount, &rec.RestoredCount,
		&rec.SkippedCount, &rec.FailedCount, &rec.Actor, &rec.Status, &rec.ErrorMessage, &rec.CreatedAt,
	)
	if err != nil {
		return BackupItemRestore{}, err
	}
	return rec, nil
}

// InsertBackupItemRestore records one item-level or folder restore operation.
func (d *SQLDirectory) InsertBackupItemRestore(rec BackupItemRestore) (int64, error) {
	createdAt := rec.CreatedAt
	if createdAt <= 0 {
		createdAt = time.Now().UTC().Unix()
	}
	res, err := d.db.Exec(
		`INSERT INTO backup_item_restores (
			run_id, source_mailbox, target_mailbox, restore_mode,
			destination_mode, destination_folder, requested_count, restored_count,
			skipped_count, failed_count, actor, status, error_message, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.RunID, strings.TrimSpace(rec.SourceMailbox), strings.TrimSpace(rec.TargetMailbox),
		strings.TrimSpace(rec.RestoreMode), strings.TrimSpace(rec.DestinationMode),
		strings.TrimSpace(rec.DestinationFolder), rec.RequestedCount, rec.RestoredCount,
		rec.SkippedCount, rec.FailedCount, strings.TrimSpace(rec.Actor),
		strings.TrimSpace(rec.Status), truncateErr(rec.ErrorMessage, 500), createdAt,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListBackupItemRestores returns item-level restore history rows newest first.
func (d *SQLDirectory) ListBackupItemRestores(f BackupItemRestoreFilter) ([]BackupItemRestore, error) {
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var conds []string
	var args []any
	if f.RunID > 0 {
		conds = append(conds, `run_id = ?`)
		args = append(args, f.RunID)
	}
	if strings.TrimSpace(f.TargetMailbox) != "" {
		conds = append(conds, `target_mailbox = ?`)
		args = append(args, strings.TrimSpace(f.TargetMailbox))
	}
	where := ""
	if len(conds) > 0 {
		where = ` WHERE ` + strings.Join(conds, ` AND `)
	}
	args = append(args, limit)
	query := `SELECT ` + backupItemRestoreSelectCols + ` FROM backup_item_restores` + where + ` ORDER BY id DESC LIMIT ?`
	return queryRows(d.db, query, args, func(rows *sql.Rows) (BackupItemRestore, error) {
		return scanBackupItemRestore(rows)
	})
}

func truncateErr(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max]
}
