package admin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/backup"
	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

func (s *Server) requireBackupCap(next http.HandlerFunc) http.HandlerFunc {
	return s.requireMethodCap(s.canReadBackups, s.canOperateBackups, next)
}

func (s *Server) registerBackupRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/backups/targets", s.protect(s.requireBackupCap(s.handleListBackupTargets)))
	mux.Handle("POST /admin/backups/targets", s.protect(s.requireBackupCap(s.handleCreateBackupTarget)))
	mux.Handle("GET /admin/backups/targets/{id}", s.protect(s.requireBackupCap(s.handleGetBackupTarget)))
	mux.Handle("PUT /admin/backups/targets/{id}", s.protect(s.requireBackupCap(s.handleUpdateBackupTarget)))
	mux.Handle("DELETE /admin/backups/targets/{id}", s.protect(s.requireBackupCap(s.handleDeleteBackupTarget)))
	mux.Handle("POST /admin/backups/targets/{id}/test", s.protect(s.requireBackupCap(s.handleTestBackupTarget)))
	mux.Handle("GET /admin/backups/targets/{id}/objects", s.protect(s.requireBackupCap(s.handleListBackupObjects)))
	mux.Handle("DELETE /admin/backups/targets/{id}/objects", s.protect(s.requireBackupCap(s.handleDeleteBackupObject)))

	mux.Handle("GET /admin/backups/policies", s.protect(s.requireBackupCap(s.handleListBackupPolicies)))
	mux.Handle("POST /admin/backups/policies", s.protect(s.requireBackupCap(s.handleCreateBackupPolicy)))
	mux.Handle("GET /admin/backups/policies/{id}", s.protect(s.requireBackupCap(s.handleGetBackupPolicy)))
	mux.Handle("PUT /admin/backups/policies/{id}", s.protect(s.requireBackupCap(s.handleUpdateBackupPolicy)))
	mux.Handle("DELETE /admin/backups/policies/{id}", s.protect(s.requireBackupCap(s.handleDeleteBackupPolicy)))
	mux.Handle("POST /admin/backups/policies/{id}/run", s.protect(s.requireBackupCap(s.handleRunBackupPolicy)))

	mux.Handle("GET /admin/backups/runs", s.protect(s.requireBackupCap(s.handleListBackupRuns)))
	mux.Handle("POST /admin/backups/runs/{id}/verify", s.protect(s.requireBackupCap(s.handleVerifyBackupRun)))
	mux.Handle("POST /admin/backups/runs/{id}/drill", s.protect(s.requireBackupCap(s.handleRunBackupDrill)))
	mux.Handle("GET /admin/backups/runs/{id}/mailboxes", s.protect(s.requireBackupCap(s.handleListBackupRunMailboxes)))
	mux.Handle("GET /admin/backups/runs/{id}/browse", s.protect(s.requireBackupCap(s.handleBrowseBackupRun)))
	mux.Handle("POST /admin/backups/runs/{id}/restore-items", s.protect(s.requireBackupCap(s.handleRestoreBackupItems)))

	mux.Handle("GET /admin/backups/drills", s.protect(s.requireBackupCap(s.handleListBackupDrills)))
	mux.Handle("GET /admin/backups/drills/{id}", s.protect(s.requireBackupCap(s.handleGetBackupDrill)))
	mux.Handle("GET /admin/backups/restores", s.protect(s.requireBackupCap(s.handleListBackupRestores)))

	s.registerBackupUIRoutes(mux)
}

type backupTargetInput struct {
	Name                   string  `json:"name"`
	Kind                   string  `json:"kind"`
	Enabled                *bool   `json:"enabled"`
	S3Endpoint             *string `json:"s3_endpoint"`
	S3Region               *string `json:"s3_region"`
	S3Bucket               *string `json:"s3_bucket"`
	S3Prefix               *string `json:"s3_prefix"`
	S3AccessKey            string  `json:"s3_access_key"`
	ClearS3AccessKey       bool    `json:"clear_s3_access_key"`
	S3SecretKey            string  `json:"s3_secret_key"`
	ClearS3SecretKey       bool    `json:"clear_s3_secret_key"`
	S3PathStyle            *bool   `json:"s3_path_style"`
	S3SSE                  *string `json:"s3_sse"`
	S3KMSKeyID             *string `json:"s3_kms_key_id"`
	SFTPHost               *string `json:"sftp_host"`
	SFTPPort               *int    `json:"sftp_port"`
	SFTPUser               *string `json:"sftp_user"`
	SFTPPath               *string `json:"sftp_path"`
	SFTPHostKey            *string `json:"sftp_host_key"`
	SFTPPrivateKey         string  `json:"sftp_private_key"`
	ClearSFTPPrivateKey    bool    `json:"clear_sftp_private_key"`
	SFTPPassword           string  `json:"sftp_password"`
	ClearSFTPPassword      bool    `json:"clear_sftp_password"`
	LocalPath              *string `json:"local_path"`
	AllowInternal          *bool   `json:"allow_internal"`
	EncryptEnabled         *bool   `json:"encrypt_enabled"`
	EncryptPassphrase      string  `json:"encrypt_passphrase"`
	ClearEncryptPassphrase bool    `json:"clear_encrypt_passphrase"`
}

type backupPolicyInput struct {
	Name           string `json:"name"`
	TargetID       *int64 `json:"target_id"`
	Scope          string `json:"scope"`
	IncludeLogs    *bool  `json:"include_logs"`
	Compression    string `json:"compression"`
	SchedulePreset string `json:"schedule_preset"`
	CronExpr       string `json:"cron_expr"`
	Timezone       string `json:"timezone"`
	RetentionMode  string `json:"retention_mode"`
	RetainCount    *int   `json:"retain_count"`
	RetainDays     *int   `json:"retain_days"`
	GFSDaily       *int   `json:"gfs_daily"`
	GFSWeekly      *int   `json:"gfs_weekly"`
	GFSMonthly     *int   `json:"gfs_monthly"`
	Enabled        *bool  `json:"enabled"`
	DrillMode      string `json:"drill_mode"`
}

func redactBackupTarget(t directory.BackupTarget) directory.BackupTarget {
	t.S3AccessKeySet = t.S3AccessKey != "" || t.S3AccessKeySet
	t.S3SecretKeySet = t.S3SecretKey != "" || t.S3SecretKeySet
	t.SFTPPrivateKeySet = t.SFTPPrivateKey != "" || t.SFTPPrivateKeySet
	t.SFTPPasswordSet = t.SFTPPassword != "" || t.SFTPPasswordSet
	t.EncryptPassphraseSet = t.EncryptPassphrase != "" || t.EncryptPassphraseSet
	t.S3AccessKey = ""
	t.S3SecretKey = ""
	t.SFTPPrivateKey = ""
	t.SFTPPassword = ""
	t.EncryptPassphrase = ""
	return t
}

func validateBackupTarget(t directory.BackupTarget) error {
	if t.EncryptEnabled && !t.EncryptPassphraseSet && t.EncryptPassphrase == "" {
		return errors.New("encrypt_passphrase is required when client-side encryption is enabled")
	}
	if _, err := backup.NewObjectStore(t); err != nil {
		return err
	}
	return nil
}

func buildTargetFromCreate(in backupTargetInput) directory.BackupTarget {
	t := directory.BackupTarget{
		Name:              strings.TrimSpace(in.Name),
		Kind:              strings.ToLower(strings.TrimSpace(in.Kind)),
		Enabled:           true,
		SFTPPort:          22,
		S3AccessKey:       in.S3AccessKey,
		S3SecretKey:       in.S3SecretKey,
		SFTPPrivateKey:    in.SFTPPrivateKey,
		SFTPPassword:      in.SFTPPassword,
		EncryptPassphrase: in.EncryptPassphrase,
	}
	applyTargetPtrFields(&t, in)
	return t
}

func applyTargetPtrFields(t *directory.BackupTarget, in backupTargetInput) {
	if in.Name != "" {
		t.Name = strings.TrimSpace(in.Name)
	}
	if in.Kind != "" {
		t.Kind = strings.ToLower(strings.TrimSpace(in.Kind))
	}
	applyPtrBool(&t.Enabled, in.Enabled)
	applyPtrStr(&t.S3Endpoint, in.S3Endpoint)
	applyPtrStr(&t.S3Region, in.S3Region)
	applyPtrStr(&t.S3Bucket, in.S3Bucket)
	applyPtrStr(&t.S3Prefix, in.S3Prefix)
	applyPtrBool(&t.S3PathStyle, in.S3PathStyle)
	applyPtrStr(&t.S3SSE, in.S3SSE)
	applyPtrStr(&t.S3KMSKeyID, in.S3KMSKeyID)
	applyTargetSFTPAndLocalPtrs(t, in)
}

func applyTargetSFTPAndLocalPtrs(t *directory.BackupTarget, in backupTargetInput) {
	applyPtrStr(&t.SFTPHost, in.SFTPHost)
	if in.SFTPPort != nil && *in.SFTPPort > 0 {
		t.SFTPPort = *in.SFTPPort
	}
	applyPtrStr(&t.SFTPUser, in.SFTPUser)
	applyPtrStr(&t.SFTPPath, in.SFTPPath)
	applyPtrStr(&t.SFTPHostKey, in.SFTPHostKey)
	applyPtrStr(&t.LocalPath, in.LocalPath)
	applyPtrBool(&t.AllowInternal, in.AllowInternal)
	applyPtrBool(&t.EncryptEnabled, in.EncryptEnabled)
}

func applyPtrBool(dst *bool, src *bool) {
	if src != nil {
		*dst = *src
	}
}

func applyPtrStr(dst *string, src *string) {
	if src != nil {
		*dst = strings.TrimSpace(*src)
	}
}

func applyTargetSecretEdits(t *directory.BackupTarget, cur directory.BackupTarget, in backupTargetInput) {
	t.ClearS3AccessKey = in.ClearS3AccessKey
	t.ClearS3SecretKey = in.ClearS3SecretKey
	t.ClearSFTPPrivateKey = in.ClearSFTPPrivateKey
	t.ClearSFTPPassword = in.ClearSFTPPassword
	t.ClearEncryptPassphrase = in.ClearEncryptPassphrase
	t.S3AccessKey = chooseSecret(in.S3AccessKey, cur.S3AccessKey, in.ClearS3AccessKey)
	t.S3SecretKey = chooseSecret(in.S3SecretKey, cur.S3SecretKey, in.ClearS3SecretKey)
	t.SFTPPrivateKey = chooseSecret(in.SFTPPrivateKey, cur.SFTPPrivateKey, in.ClearSFTPPrivateKey)
	t.SFTPPassword = chooseSecret(in.SFTPPassword, cur.SFTPPassword, in.ClearSFTPPassword)
	t.EncryptPassphrase = chooseSecret(in.EncryptPassphrase, cur.EncryptPassphrase, in.ClearEncryptPassphrase)
}

func chooseSecret(next, cur string, clear bool) string {
	if clear {
		return ""
	}
	if next != "" {
		return next
	}
	return cur
}

func (s *Server) handleListBackupTargets(w http.ResponseWriter, _ *http.Request) {
	list, err := s.dir.ListBackupTargets()
	if err != nil {
		s.fail(w, "could not list backup targets", err, http.StatusInternalServerError)
		return
	}
	for i := range list {
		list[i] = redactBackupTarget(list[i])
	}
	writeJSON(w, list)
}

func (s *Server) handleGetBackupTarget(w http.ResponseWriter, r *http.Request) {
	id, err := parsePositiveID(r.PathValue("id"))
	if err != nil {
		http.Error(w, "invalid target id", http.StatusBadRequest)
		return
	}
	t, ok, err := s.dir.GetBackupTarget(id)
	if err != nil {
		s.fail(w, "could not read backup target", err, http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "backup target not found", http.StatusNotFound)
		return
	}
	writeJSON(w, redactBackupTarget(t))
}

func (s *Server) handleCreateBackupTarget(w http.ResponseWriter, r *http.Request) {
	var in backupTargetInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	t := buildTargetFromCreate(in)
	if err := validateBackupTarget(t); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	id, err := s.dir.CreateBackupTarget(t)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	created, ok, err := s.dir.GetBackupTarget(id)
	if err != nil || !ok {
		writeJSONStatus(w, http.StatusCreated, map[string]int64{"id": id})
		return
	}
	writeJSONStatus(w, http.StatusCreated, redactBackupTarget(created))
}

func (s *Server) handleUpdateBackupTarget(w http.ResponseWriter, r *http.Request) {
	id, err := parsePositiveID(r.PathValue("id"))
	if err != nil {
		http.Error(w, "invalid target id", http.StatusBadRequest)
		return
	}
	cur, ok, err := s.dir.GetBackupTarget(id)
	if err != nil {
		s.fail(w, "could not read backup target", err, http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "backup target not found", http.StatusNotFound)
		return
	}
	var in backupTargetInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	next := cur
	applyTargetPtrFields(&next, in)
	applyTargetSecretEdits(&next, cur, in)
	if err := validateBackupTarget(next); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if _, err := s.dir.UpdateBackupTarget(next); err != nil {
		s.fail(w, "could not update backup target", err, http.StatusBadRequest)
		return
	}
	updated, _, err := s.dir.GetBackupTarget(id)
	if err != nil {
		s.fail(w, "could not reload backup target", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, redactBackupTarget(updated))
}

func (s *Server) handleDeleteBackupTarget(w http.ResponseWriter, r *http.Request) {
	id, err := parsePositiveID(r.PathValue("id"))
	if err != nil {
		http.Error(w, "invalid target id", http.StatusBadRequest)
		return
	}
	ok, err := s.dir.DeleteBackupTarget(id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if !ok {
		http.Error(w, "backup target not found", http.StatusNotFound)
		return
	}
	writeJSON(w, map[string]bool{"deleted": true})
}

func (s *Server) handleTestBackupTarget(w http.ResponseWriter, r *http.Request) {
	id, err := parsePositiveID(r.PathValue("id"))
	if err != nil {
		http.Error(w, "invalid target id", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	runner := backup.NewRunner(backup.RunnerDeps{Dir: s.dir})
	err = runner.TestTarget(ctx, id, time.Now().UTC())
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		writeJSONStatus(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) handleListBackupObjects(w http.ResponseWriter, r *http.Request) {
	id, err := parsePositiveID(r.PathValue("id"))
	if err != nil {
		http.Error(w, "invalid target id", http.StatusBadRequest)
		return
	}
	t, ok, err := s.dir.GetBackupTarget(id)
	if err != nil {
		s.fail(w, "could not read backup target", err, http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "backup target not found", http.StatusNotFound)
		return
	}
	st, err := backup.NewObjectStore(t)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	objs, err := st.List(ctx, r.URL.Query().Get("prefix"))
	if err != nil {
		s.fail(w, "could not list remote backup objects", err, http.StatusBadGateway)
		return
	}
	if objs == nil {
		objs = []backup.RemoteObject{}
	}
	writeJSON(w, objs)
}

func (s *Server) handleDeleteBackupObject(w http.ResponseWriter, r *http.Request) {
	id, err := parsePositiveID(r.PathValue("id"))
	if err != nil {
		http.Error(w, "invalid target id", http.StatusBadRequest)
		return
	}
	key, err := backup.SanitizeKey(r.URL.Query().Get("key"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	t, ok, err := s.dir.GetBackupTarget(id)
	if err != nil {
		s.fail(w, "could not read backup target", err, http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "backup target not found", http.StatusNotFound)
		return
	}
	st, err := backup.NewObjectStore(t)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if err := st.Delete(ctx, key); err != nil {
		s.fail(w, "could not delete remote backup object", err, http.StatusBadGateway)
		return
	}
	writeJSON(w, map[string]any{"deleted": true, "key": key})
}

func mergeAndValidatePolicy(cur directory.BackupPolicy, in backupPolicyInput) (directory.BackupPolicy, error) {
	if in.Name != "" {
		cur.Name = strings.TrimSpace(in.Name)
	}
	if in.TargetID != nil && *in.TargetID > 0 {
		cur.TargetID = *in.TargetID
	}
	if in.Scope != "" {
		cur.Scope = strings.ToLower(strings.TrimSpace(in.Scope))
	}
	applyPtrBool(&cur.IncludeLogs, in.IncludeLogs)
	if in.Compression != "" {
		cur.Compression = strings.ToLower(strings.TrimSpace(in.Compression))
	}
	applyPolicyScheduleAndRetention(&cur, in)
	if err := validateBackupPolicy(&cur); err != nil {
		return cur, err
	}
	return cur, nil
}

func applyPolicyScheduleAndRetention(cur *directory.BackupPolicy, in backupPolicyInput) {
	if in.SchedulePreset != "" {
		cur.SchedulePreset = strings.ToLower(strings.TrimSpace(in.SchedulePreset))
	}
	if in.CronExpr != "" {
		cur.CronExpr = strings.TrimSpace(in.CronExpr)
	}
	if in.Timezone != "" {
		cur.Timezone = strings.TrimSpace(in.Timezone)
	}
	if in.RetentionMode != "" {
		cur.RetentionMode = strings.ToLower(strings.TrimSpace(in.RetentionMode))
	}
	applyIntPtr(&cur.RetainCount, in.RetainCount)
	applyIntPtr(&cur.RetainDays, in.RetainDays)
	applyIntPtr(&cur.GFSDaily, in.GFSDaily)
	applyIntPtr(&cur.GFSWeekly, in.GFSWeekly)
	applyIntPtr(&cur.GFSMonthly, in.GFSMonthly)
	applyPtrBool(&cur.Enabled, in.Enabled)
	if in.DrillMode != "" {
		cur.DrillMode = strings.ToLower(strings.TrimSpace(in.DrillMode))
	}
}

func applyIntPtr(dst, src *int) {
	if src != nil {
		*dst = *src
	}
}

func validateBackupPolicy(p *directory.BackupPolicy) error {
	if p.Name == "" || p.TargetID <= 0 {
		return errors.New("policy name and target_id are required")
	}
	if err := validatePolicyModes(p); err != nil {
		return err
	}
	resolved, err := backup.ResolveCronExpr(p.SchedulePreset, p.CronExpr)
	if err != nil {
		return err
	}
	p.CronExpr = resolved
	nextAt, err := backup.ComputeNextRun(*p, time.Now().UTC())
	if err != nil {
		return err
	}
	p.NextRunAt = nextAt
	return nil
}

func validatePolicyModes(p *directory.BackupPolicy) error {
	if p.Scope != backup.ScopeDB && p.Scope != backup.ScopeMail && p.Scope != backup.ScopeFull {
		return errors.New("scope must be db, mail, or full")
	}
	if p.Compression != backup.CompressZstd && p.Compression != backup.CompressGzip {
		return errors.New("compression must be zstd or gzip")
	}
	if p.RetentionMode != backup.RetentionCountDays && p.RetentionMode != backup.RetentionGFS {
		return errors.New("retention_mode must be count_days or gfs")
	}
	if p.DrillMode == "" {
		p.DrillMode = backup.DrillDisabled
	}
	if !backup.ValidDrillMode(p.DrillMode) {
		return errors.New("drill_mode must be disabled, after_backup, weekly, or monthly")
	}
	p.DrillNextRunAt = backup.ComputeNextDrillRun(p.DrillMode, time.Now().UTC())
	return nil
}

func defaultBackupPolicy() directory.BackupPolicy {
	return directory.BackupPolicy{
		Scope:          backup.ScopeFull,
		Compression:    backup.CompressZstd,
		SchedulePreset: backup.PresetDaily,
		CronExpr:       "0 2 * * *",
		Timezone:       "UTC",
		RetentionMode:  backup.RetentionCountDays,
		RetainCount:    14,
		RetainDays:     30,
		GFSDaily:       7,
		GFSWeekly:      4,
		GFSMonthly:     6,
		Enabled:        true,
		DrillMode:      backup.DrillDisabled,
	}
}

func (s *Server) handleListBackupPolicies(w http.ResponseWriter, _ *http.Request) {
	list, err := s.dir.ListBackupPolicies()
	if err != nil {
		s.fail(w, "could not list backup policies", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, list)
}

func (s *Server) handleGetBackupPolicy(w http.ResponseWriter, r *http.Request) {
	id, err := parsePositiveID(r.PathValue("id"))
	if err != nil {
		http.Error(w, "invalid policy id", http.StatusBadRequest)
		return
	}
	p, ok, err := s.dir.GetBackupPolicy(id)
	if err != nil {
		s.fail(w, "could not read backup policy", err, http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "backup policy not found", http.StatusNotFound)
		return
	}
	writeJSON(w, p)
}

func (s *Server) handleCreateBackupPolicy(w http.ResponseWriter, r *http.Request) {
	var in backupPolicyInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	pol, err := mergeAndValidatePolicy(defaultBackupPolicy(), in)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if _, ok, tErr := s.dir.GetBackupTarget(pol.TargetID); tErr != nil || !ok {
		http.Error(w, "backup target not found", http.StatusBadRequest)
		return
	}
	id, err := s.dir.CreateBackupPolicy(pol)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	created, ok, err := s.dir.GetBackupPolicy(id)
	if err != nil || !ok {
		writeJSONStatus(w, http.StatusCreated, map[string]int64{"id": id})
		return
	}
	writeJSONStatus(w, http.StatusCreated, created)
}

func (s *Server) handleUpdateBackupPolicy(w http.ResponseWriter, r *http.Request) {
	id, err := parsePositiveID(r.PathValue("id"))
	if err != nil {
		http.Error(w, "invalid policy id", http.StatusBadRequest)
		return
	}
	cur, ok, err := s.dir.GetBackupPolicy(id)
	if err != nil {
		s.fail(w, "could not read backup policy", err, http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "backup policy not found", http.StatusNotFound)
		return
	}
	var in backupPolicyInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	next, err := mergeAndValidatePolicy(cur, in)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if _, ok, tErr := s.dir.GetBackupTarget(next.TargetID); tErr != nil || !ok {
		http.Error(w, "backup target not found", http.StatusBadRequest)
		return
	}
	if _, err := s.dir.UpdateBackupPolicy(next); err != nil {
		s.fail(w, "could not update backup policy", err, http.StatusBadRequest)
		return
	}
	updated, _, err := s.dir.GetBackupPolicy(id)
	if err != nil {
		s.fail(w, "could not reload backup policy", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, updated)
}

func (s *Server) handleDeleteBackupPolicy(w http.ResponseWriter, r *http.Request) {
	id, err := parsePositiveID(r.PathValue("id"))
	if err != nil {
		http.Error(w, "invalid policy id", http.StatusBadRequest)
		return
	}
	ok, err := s.dir.DeleteBackupPolicy(id)
	if err != nil {
		s.fail(w, "could not delete backup policy", err, http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "backup policy not found", http.StatusNotFound)
		return
	}
	writeJSON(w, map[string]bool{"deleted": true})
}

func (s *Server) handleRunBackupPolicy(w http.ResponseWriter, r *http.Request) {
	id, err := parsePositiveID(r.PathValue("id"))
	if err != nil {
		http.Error(w, "invalid policy id", http.StatusBadRequest)
		return
	}
	if s.backupExec == nil {
		http.Error(w, "backup executor unavailable", http.StatusServiceUnavailable)
		return
	}
	run, err := s.backupExec.RunPolicy(r.Context(), id, "manual")
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		writeJSONStatus(w, http.StatusBadGateway, map[string]any{"ok": false, "run": run, "error": err.Error()})
		return
	}
	writeJSON(w, run)
}

func (s *Server) handleListBackupRuns(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var flt directory.BackupRunFilter
	if rawPol := strings.TrimSpace(q.Get("policy_id")); rawPol != "" {
		pid, err := parsePositiveID(rawPol)
		if err != nil {
			http.Error(w, "invalid policy_id", http.StatusBadRequest)
			return
		}
		flt.PolicyID = pid
	}
	flt.Status = strings.TrimSpace(q.Get("status"))
	if rawLim := strings.TrimSpace(q.Get("limit")); rawLim != "" {
		lim, err := strconv.Atoi(rawLim)
		if err != nil || lim <= 0 {
			http.Error(w, "invalid limit", http.StatusBadRequest)
			return
		}
		flt.Limit = lim
	}
	runs, err := s.dir.ListBackupRuns(flt)
	if err != nil {
		s.fail(w, "could not list backup runs", err, http.StatusInternalServerError)
		return
	}
	if runs == nil {
		runs = []directory.BackupRun{}
	}
	writeJSON(w, runs)
}

func (s *Server) handleVerifyBackupRun(w http.ResponseWriter, r *http.Request) {
	id, err := parsePositiveID(r.PathValue("id"))
	if err != nil {
		http.Error(w, "invalid run id", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	var (
		ok   bool
		msg  string
		vErr error
	)
	if s.backupExec != nil {
		ok, msg, vErr = s.backupExec.VerifyRun(ctx, id)
	} else {
		ok, msg, vErr = backup.NewRunner(backup.RunnerDeps{Dir: s.dir}).VerifyRun(ctx, id, time.Now().UTC())
	}
	if vErr != nil {
		if strings.Contains(vErr.Error(), "not found") {
			http.Error(w, vErr.Error(), http.StatusNotFound)
			return
		}
		writeJSONStatus(w, http.StatusBadGateway, map[string]any{"ok": ok, "error": msg})
		return
	}
	writeJSON(w, map[string]any{"ok": ok})
}

func parsePositiveID(raw string) (int64, error) {
	id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || id <= 0 {
		return 0, errors.New("invalid id")
	}
	return id, nil
}

func (s *Server) handleListBackupDrills(w http.ResponseWriter, r *http.Request) {
	flt, err := parseBackupDrillFilter(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	drills, err := s.dir.ListBackupRestoreDrills(flt)
	if err != nil {
		s.fail(w, "could not list backup restore drills", err, http.StatusInternalServerError)
		return
	}
	if drills == nil {
		drills = []directory.BackupRestoreDrill{}
	}
	writeJSON(w, drills)
}

func parseBackupDrillFilter(r *http.Request) (directory.BackupDrillFilter, error) {
	q := r.URL.Query()
	var flt directory.BackupDrillFilter
	if rawPol := strings.TrimSpace(q.Get("policy_id")); rawPol != "" {
		pid, err := parsePositiveID(rawPol)
		if err != nil {
			return flt, errors.New("invalid policy_id")
		}
		flt.PolicyID = pid
	}
	if rawRun := strings.TrimSpace(q.Get("run_id")); rawRun != "" {
		rid, err := parsePositiveID(rawRun)
		if err != nil {
			return flt, errors.New("invalid run_id")
		}
		flt.RunID = rid
	}
	flt.Status = strings.TrimSpace(q.Get("status"))
	if rawLim := strings.TrimSpace(q.Get("limit")); rawLim != "" {
		lim, err := strconv.Atoi(rawLim)
		if err != nil || lim <= 0 {
			return flt, errors.New("invalid limit")
		}
		flt.Limit = lim
	}
	return flt, nil
}

func (s *Server) handleGetBackupDrill(w http.ResponseWriter, r *http.Request) {
	id, err := parsePositiveID(r.PathValue("id"))
	if err != nil {
		http.Error(w, "invalid drill id", http.StatusBadRequest)
		return
	}
	dr, ok, err := s.dir.GetBackupRestoreDrill(id)
	if err != nil {
		s.fail(w, "could not read restore drill", err, http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "restore drill not found", http.StatusNotFound)
		return
	}
	writeJSON(w, dr)
}

func (s *Server) handleRunBackupDrill(w http.ResponseWriter, r *http.Request) {
	id, err := parsePositiveID(r.PathValue("id"))
	if err != nil {
		http.Error(w, "invalid run id", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	var (
		dr   directory.BackupRestoreDrill
		dErr error
	)
	if s.backupExec != nil {
		dr, dErr = s.backupExec.RunRestoreDrill(ctx, id, "manual")
	} else {
		dr, dErr = backup.NewRunner(backup.RunnerDeps{Dir: s.dir}).RunRestoreDrill(ctx, id, "manual", time.Now().UTC())
	}
	if dErr != nil {
		if strings.Contains(dErr.Error(), "not found") {
			http.Error(w, dErr.Error(), http.StatusNotFound)
			return
		}
		writeJSONStatus(w, http.StatusBadGateway, map[string]any{"ok": false, "drill": dr, "error": dErr.Error()})
		return
	}
	writeJSON(w, dr)
}

func (s *Server) handleListBackupRunMailboxes(w http.ResponseWriter, r *http.Request) {
	id, err := parsePositiveID(r.PathValue("id"))
	if err != nil {
		http.Error(w, "invalid run id", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	var (
		mbs  []backup.BackupMailboxEntry
		lErr error
	)
	if s.backupExec != nil {
		mbs, lErr = s.backupExec.InspectRunMailboxes(ctx, id)
	} else {
		mbs, lErr = backup.NewRunner(backup.RunnerDeps{Dir: s.dir}).InspectRunMailboxes(ctx, id)
	}
	if lErr != nil {
		s.writeBackupBrowseErr(w, lErr)
		return
	}
	if mbs == nil {
		mbs = []backup.BackupMailboxEntry{}
	}
	writeJSON(w, mbs)
}

func (s *Server) handleBrowseBackupRun(w http.ResponseWriter, r *http.Request) {
	id, err := parsePositiveID(r.PathValue("id"))
	if err != nil {
		http.Error(w, "invalid run id", http.StatusBadRequest)
		return
	}
	q := r.URL.Query()
	mailbox := strings.TrimSpace(q.Get("mailbox"))
	if mailbox == "" {
		http.Error(w, "mailbox is required", http.StatusBadRequest)
		return
	}
	folderID, limit, pErr := parseBrowseParams(q.Get("folder_id"), q.Get("limit"))
	if pErr != nil {
		http.Error(w, pErr.Error(), http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	res, bErr := s.browseBackupRun(ctx, id, mailbox, folderID, q.Get("kind"), q.Get("q"), limit)
	if bErr != nil {
		s.writeBackupBrowseErr(w, bErr)
		return
	}
	writeJSON(w, res)
}

func (s *Server) browseBackupRun(ctx context.Context, runID int64, mailbox string, folderID int64, kind, query string, limit int) (backup.BackupBrowseResult, error) {
	if s.backupExec != nil {
		return s.backupExec.BrowseRunMailbox(ctx, runID, mailbox, folderID, kind, query, limit)
	}
	return backup.NewRunner(backup.RunnerDeps{Dir: s.dir}).BrowseRunMailbox(ctx, runID, mailbox, "", folderID, kind, query, limit)
}

func parseBrowseParams(rawFolder, rawLimit string) (int64, int, error) {
	var folderID int64
	if strings.TrimSpace(rawFolder) != "" {
		fid, err := strconv.ParseInt(strings.TrimSpace(rawFolder), 10, 64)
		if err != nil || fid < 0 {
			return 0, 0, errors.New("invalid folder_id")
		}
		folderID = fid
	}
	limit := 100
	if strings.TrimSpace(rawLimit) != "" {
		l, err := strconv.Atoi(strings.TrimSpace(rawLimit))
		if err != nil || l <= 0 || l > 500 {
			return 0, 0, errors.New("invalid limit")
		}
		limit = l
	}
	return folderID, limit, nil
}

func (s *Server) writeBackupBrowseErr(w http.ResponseWriter, err error) {
	if strings.Contains(err.Error(), "not found") {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	http.Error(w, err.Error(), http.StatusBadGateway)
}

func (s *Server) handleRestoreBackupItems(w http.ResponseWriter, r *http.Request) {
	id, err := parsePositiveID(r.PathValue("id"))
	if err != nil {
		http.Error(w, "invalid run id", http.StatusBadRequest)
		return
	}
	var req BackupItemRestoreRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if err := validateItemRestoreRequest(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if s.backupExec == nil {
		http.Error(w, "backup executor unavailable", http.StatusServiceUnavailable)
		return
	}
	actor := s.backupActor(r)
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	rec, rErr := s.backupExec.RestoreRunItems(ctx, id, actor, req)
	if rErr != nil {
		s.writeBackupRestoreErr(w, rec, rErr)
		return
	}
	writeJSON(w, rec)
}

func validateItemRestoreRequest(req *BackupItemRestoreRequest) error {
	req.SourceMailbox = strings.TrimSpace(req.SourceMailbox)
	req.TargetMailbox = strings.TrimSpace(req.TargetMailbox)
	req.Mode = strings.ToLower(strings.TrimSpace(req.Mode))
	req.DestinationMode = strings.ToLower(strings.TrimSpace(req.DestinationMode))
	req.DestinationFolder = strings.TrimSpace(req.DestinationFolder)
	if req.SourceMailbox == "" {
		return errors.New("source_mailbox is required")
	}
	if req.TargetMailbox == "" {
		req.TargetMailbox = req.SourceMailbox
	}
	if req.DestinationMode == "" {
		req.DestinationMode = objectstore.RestoreDestRecoveryFolder
	}
	if req.DestinationMode != objectstore.RestoreDestRecoveryFolder && req.DestinationMode != objectstore.RestoreDestOriginalFolder {
		return errors.New("destination_mode must be recovery_folder or original_folder")
	}
	if req.Mode == "" {
		req.Mode = objectstore.RestoreModeItems
	}
	return validateItemRestoreMode(req)
}

func validateItemRestoreMode(req *BackupItemRestoreRequest) error {
	if req.Mode == objectstore.RestoreModeFolder {
		if req.FolderID <= 0 {
			return errors.New("folder_id is required for folder restore")
		}
		return nil
	}
	if req.Mode == objectstore.RestoreModeItems {
		if len(req.MessageIDs) == 0 {
			return errors.New("message_ids is required for item restore")
		}
		return nil
	}
	return errors.New("mode must be items or folder")
}

func (s *Server) writeBackupRestoreErr(w http.ResponseWriter, rec directory.BackupItemRestore, err error) {
	if strings.Contains(err.Error(), "not found") {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	writeJSONStatus(w, http.StatusBadGateway, map[string]any{"ok": false, "restore": rec, "error": err.Error()})
}

func (s *Server) backupActor(r *http.Request) string {
	if cl := claimsOf(r); cl.Login != "" {
		return cl.Login
	}
	return "admin"
}

func (s *Server) handleListBackupRestores(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var flt directory.BackupItemRestoreFilter
	if rawRun := strings.TrimSpace(q.Get("run_id")); rawRun != "" {
		rid, err := parsePositiveID(rawRun)
		if err != nil {
			http.Error(w, "invalid run_id", http.StatusBadRequest)
			return
		}
		flt.RunID = rid
	}
	flt.TargetMailbox = strings.TrimSpace(q.Get("target_mailbox"))
	if rawLim := strings.TrimSpace(q.Get("limit")); rawLim != "" {
		lim, err := strconv.Atoi(rawLim)
		if err != nil || lim <= 0 {
			http.Error(w, "invalid limit", http.StatusBadRequest)
			return
		}
		flt.Limit = lim
	}
	rows, err := s.dir.ListBackupItemRestores(flt)
	if err != nil {
		s.fail(w, "could not list item restores", err, http.StatusInternalServerError)
		return
	}
	if rows == nil {
		rows = []directory.BackupItemRestore{}
	}
	writeJSON(w, rows)
}
