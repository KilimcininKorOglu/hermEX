package backup

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"hermex/internal/atomicfile"
	"hermex/internal/directory"
)

// Policy scopes.
const (
	ScopeDB   = "db"
	ScopeMail = "mail"
	ScopeFull = "full"
)

// DirectoryStore is the subset of *directory.SQLDirectory needed by backup runner.
type DirectoryStore interface {
	GetBackupTarget(id int64) (directory.BackupTarget, bool, error)
	ListBackupPolicies() ([]directory.BackupPolicy, error)
	GetBackupPolicy(id int64) (directory.BackupPolicy, bool, error)
	UpdateBackupTargetTestStatus(id int64, ok bool, errMsg string, testedAt int64) error
	UpdateBackupPolicyScheduleState(id, nextRunAt, lastRunAt int64, status, errMsg string) error
	UpdateBackupPolicyDrillState(id, nextRunAt, lastRunAt int64, status, errMsg string) error
	InsertBackupRun(r directory.BackupRun) (int64, error)
	FinishBackupRun(r directory.BackupRun) error
	MarkBackupRunVerified(id, verifiedAt int64, ok bool, errMsg string) error
	MarkBackupRunsPruned(ids []int64, prunedAt int64) error
	ListBackupRuns(f directory.BackupRunFilter) ([]directory.BackupRun, error)
	GetBackupRun(id int64) (directory.BackupRun, bool, error)
	InsertBackupRestoreDrill(dr directory.BackupRestoreDrill) (int64, error)
	FinishBackupRestoreDrill(dr directory.BackupRestoreDrill) error
}

// RunnerDeps injects database, directory, and mailbox staging hooks into Runner.
type RunnerDeps struct {
	Dir         DirectoryStore
	Database    *sql.DB
	DBName      string
	DumpCommand func(ctx context.Context, dbName string, includeLogs bool, out io.Writer) error
	StageMail   func(ctx context.Context, destDir string) error
}

// Runner executes backup policies, off-site verification, retention pruning, and target checks.
type Runner struct {
	deps RunnerDeps
}

// NewRunner constructs a backup Runner with the given dependencies.
func NewRunner(deps RunnerDeps) *Runner {
	return &Runner{deps: deps}
}

// ComputeNextRun calculates the next scheduled UTC Unix timestamp for policy p after `after`.
func ComputeNextRun(p directory.BackupPolicy, after time.Time) (int64, error) {
	expr, err := ResolveCronExpr(p.SchedulePreset, p.CronExpr)
	if err != nil {
		return 0, err
	}
	sched, err := ParseCron(expr, p.Timezone)
	if err != nil {
		return 0, err
	}
	next := sched.Next(after)
	if next.IsZero() {
		return 0, errors.New("backup: schedule produced no future run within 5 years")
	}
	return next.Unix(), nil
}

// TestTarget runs a write/delete connectivity check against targetID and persists its result.
func (r *Runner) TestTarget(ctx context.Context, targetID int64, now time.Time) error {
	tgt, ok, err := r.deps.Dir.GetBackupTarget(targetID)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("backup: target %d not found", targetID)
	}
	store, err := NewObjectStore(tgt)
	if err == nil {
		err = store.Test(ctx)
	}
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	if uErr := r.deps.Dir.UpdateBackupTargetTestStatus(targetID, err == nil, msg, now.Unix()); uErr != nil {
		return errors.Join(err, uErr)
	}
	return err
}

// RunPolicy executes one backup policy end-to-end, uploads the artifact and
// manifest to its target, updates policy schedule state, and prunes aged runs.
func (r *Runner) RunPolicy(ctx context.Context, policyID int64, triggerKind string, now time.Time) (directory.BackupRun, error) {
	pol, tgt, err := r.loadPolicyAndTarget(policyID)
	if err != nil {
		return directory.BackupRun{}, err
	}
	run := directory.BackupRun{
		PolicyID:    pol.ID,
		PolicyName:  pol.Name,
		TargetID:    tgt.ID,
		TargetName:  tgt.Name,
		Scope:       pol.Scope,
		TriggerKind: triggerKind,
		Status:      "running",
		Encrypted:   tgt.EncryptEnabled,
		Compression: pol.Compression,
		StartedAt:   now.Unix(),
	}
	runID, err := r.deps.Dir.InsertBackupRun(run)
	if err != nil {
		return directory.BackupRun{}, err
	}
	run.ID = runID

	finished, runErr := r.executeBackupWork(ctx, pol, tgt, run, now)
	r.recordRunCompletion(pol, &finished, runErr, now)
	if runErr != nil {
		return finished, runErr
	}
	if strings.EqualFold(strings.TrimSpace(pol.DrillMode), DrillAfterBackup) {
		r.runPostBackupDrill(ctx, finished.ID, now)
	}
	r.prunePolicyRuns(ctx, pol, tgt, now)
	return finished, nil
}

func (r *Runner) runPostBackupDrill(ctx context.Context, runID int64, now time.Time) {
	if _, err := r.RunRestoreDrill(ctx, runID, DrillAfterBackup, now); err != nil {
		return
	}
}

func (r *Runner) loadPolicyAndTarget(policyID int64) (directory.BackupPolicy, directory.BackupTarget, error) {
	pol, ok, err := r.deps.Dir.GetBackupPolicy(policyID)
	if err != nil {
		return directory.BackupPolicy{}, directory.BackupTarget{}, err
	}
	if !ok {
		return directory.BackupPolicy{}, directory.BackupTarget{}, fmt.Errorf("backup: policy %d not found", policyID)
	}
	tgt, ok, err := r.deps.Dir.GetBackupTarget(pol.TargetID)
	if err != nil {
		return directory.BackupPolicy{}, directory.BackupTarget{}, err
	}
	if !ok {
		return directory.BackupPolicy{}, directory.BackupTarget{}, fmt.Errorf("backup: target %d not found", pol.TargetID)
	}
	if !tgt.Enabled {
		return directory.BackupPolicy{}, directory.BackupTarget{}, fmt.Errorf("backup: target %q is disabled", tgt.Name)
	}
	if tgt.EncryptEnabled && tgt.EncryptPassphrase == "" {
		return directory.BackupPolicy{}, directory.BackupTarget{}, fmt.Errorf("backup: target %q requires encryption passphrase", tgt.Name)
	}
	return pol, tgt, nil
}

func (r *Runner) executeBackupWork(ctx context.Context, pol directory.BackupPolicy, tgt directory.BackupTarget, run directory.BackupRun, now time.Time) (directory.BackupRun, error) {
	workDir, err := os.MkdirTemp("", "hermex-backup-*")
	if err != nil {
		return run, err
	}
	defer removeDirQuiet(workDir)

	stageDir := filepath.Join(workDir, "stage")
	if err := os.MkdirAll(stageDir, 0o700); err != nil {
		return run, err
	}
	if err := r.stageScopeContent(ctx, pol, stageDir); err != nil {
		return run, err
	}
	return r.packageAndUpload(ctx, pol, tgt, run, stageDir, workDir, now)
}

func (r *Runner) stageScopeContent(ctx context.Context, pol directory.BackupPolicy, stageDir string) error {
	scope := strings.ToLower(strings.TrimSpace(pol.Scope))
	if scope == ScopeDB || scope == ScopeFull {
		if err := r.stageDB(ctx, filepath.Join(stageDir, "db", "email.sql"), pol.IncludeLogs); err != nil {
			return err
		}
	}
	if scope == ScopeMail || scope == ScopeFull {
		if r.deps.StageMail == nil {
			return errors.New("backup: mailbox staging hook not configured")
		}
		if err := r.deps.StageMail(ctx, filepath.Join(stageDir, "mail")); err != nil {
			return err
		}
	}
	return nil
}

func (r *Runner) stageDB(ctx context.Context, sqlPath string, includeLogs bool) error {
	if err := os.MkdirAll(filepath.Dir(sqlPath), 0o700); err != nil {
		return err
	}
	return atomicfile.WriteFunc(sqlPath, 0o600, func(w io.Writer) error {
		if r.deps.DumpCommand != nil {
			return r.deps.DumpCommand(ctx, r.deps.DBName, includeLogs, w)
		}
		return DumpDatabaseSQL(ctx, r.deps.Database, r.deps.DBName, includeLogs, w)
	})
}

func (r *Runner) packageAndUpload(ctx context.Context, pol directory.BackupPolicy, tgt directory.BackupTarget, run directory.BackupRun, stageDir, workDir string, now time.Time) (directory.BackupRun, error) {
	passphrase := ""
	if tgt.EncryptEnabled {
		passphrase = tgt.EncryptPassphrase
	}
	suffix := ArtifactSuffix(pol.Compression, tgt.EncryptEnabled)
	baseName := fmt.Sprintf("%s-%d%s", now.UTC().Format("20060102T150405Z"), run.ID, suffix)
	objKey := SlugName(pol.Name) + "/" + baseName
	manKey := objKey + ".manifest.json"
	localArtifact := filepath.Join(workDir, "artifact"+suffix)
	arc, err := PackageArchive(stageDir, localArtifact, pol.Compression, passphrase)
	if err != nil {
		return run, err
	}
	localManifest := filepath.Join(workDir, "manifest.json")
	if err := writeManifestFile(localManifest, buildManifest(pol, tgt, objKey, arc, now)); err != nil {
		return run, err
	}
	store, err := NewObjectStore(tgt)
	if err != nil {
		return run, err
	}
	if err := store.PutFile(ctx, objKey, localArtifact); err != nil {
		return run, err
	}
	if err := store.PutFile(ctx, manKey, localManifest); err != nil {
		return run, err
	}
	run.ObjectKey = objKey
	run.ManifestKey = manKey
	run.SHA256 = arc.SHA256
	run.SizeBytes = arc.SizeBytes
	return run, nil
}

func buildManifest(pol directory.BackupPolicy, tgt directory.BackupTarget, objKey string, arc ArchiveResult, now time.Time) Manifest {
	return Manifest{
		Version:        1,
		CreatedAt:      now.UTC().Format(time.RFC3339),
		PolicyID:       pol.ID,
		PolicyName:     pol.Name,
		TargetName:     tgt.Name,
		Scope:          pol.Scope,
		IncludeLogs:    pol.IncludeLogs,
		Compression:    pol.Compression,
		Encrypted:      tgt.EncryptEnabled,
		ObjectKey:      objKey,
		SHA256:         arc.SHA256,
		SizeBytes:      arc.SizeBytes,
		ConfigExcluded: true,
		Note:           "config.json is excluded by design; back up key_secret separately to decrypt wrapped DB keys",
	}
}

func writeManifestFile(path string, m Manifest) error {
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.WriteFile(path, append(raw, '\n'), 0o600)
}

func (r *Runner) recordRunCompletion(pol directory.BackupPolicy, run *directory.BackupRun, runErr error, now time.Time) {
	finAt := now.Unix()
	run.FinishedAt = finAt
	if runErr != nil {
		run.Status = "failed"
		run.ErrorMessage = runErr.Error()
	} else {
		run.Status = "succeeded"
	}
	if fErr := r.deps.Dir.FinishBackupRun(*run); fErr != nil && runErr == nil {
		run.ErrorMessage = fErr.Error()
	}
	nextUnix, nErr := ComputeNextRun(pol, now)
	if nErr != nil {
		nextUnix = now.Add(24 * time.Hour).Unix()
	}
	errText := ""
	if runErr != nil {
		errText = runErr.Error()
	}
	if uErr := r.deps.Dir.UpdateBackupPolicyScheduleState(pol.ID, nextUnix, finAt, run.Status, errText); uErr != nil && runErr == nil {
		run.ErrorMessage = uErr.Error()
	}
}

func (r *Runner) prunePolicyRuns(ctx context.Context, pol directory.BackupPolicy, tgt directory.BackupTarget, now time.Time) {
	runs, err := r.deps.Dir.ListBackupRuns(directory.BackupRunFilter{PolicyID: pol.ID, Limit: 500})
	if err != nil {
		return
	}
	toPrune := SelectRunsToPrune(pol, runs, now)
	if len(toPrune) == 0 {
		return
	}
	store, err := NewObjectStore(tgt)
	if err != nil {
		return
	}
	var prunedIDs []int64
	for _, item := range toPrune {
		if dErr := store.Delete(ctx, item.ObjectKey); dErr != nil {
			continue
		}
		if item.ManifestKey != "" {
			if mErr := store.Delete(ctx, item.ManifestKey); mErr != nil {
				continue
			}
		}
		prunedIDs = append(prunedIDs, item.ID)
	}
	if len(prunedIDs) > 0 {
		if pErr := r.deps.Dir.MarkBackupRunsPruned(prunedIDs, now.Unix()); pErr != nil {
			return
		}
	}
}

// VerifyRun downloads a stored backup artifact, checks SHA-256 and stream/AEAD
// integrity, and records the result in backup_runs.
func (r *Runner) VerifyRun(ctx context.Context, runID int64, now time.Time) (bool, string, error) {
	run, ok, err := r.deps.Dir.GetBackupRun(runID)
	if err != nil {
		return false, "", err
	}
	if !ok {
		return false, "", fmt.Errorf("backup: run %d not found", runID)
	}
	if run.ObjectKey == "" || run.Status == "pruned" || run.Status == "failed" {
		return false, "", fmt.Errorf("backup: run %d has no verifiable remote artifact (status=%s)", runID, run.Status)
	}
	tgt, ok, err := r.deps.Dir.GetBackupTarget(run.TargetID)
	if err != nil {
		return false, "", err
	}
	if !ok {
		return false, "", fmt.Errorf("backup: target %d not found", run.TargetID)
	}
	vErr := r.downloadAndVerify(ctx, tgt, run)
	verMsg := ""
	if vErr != nil {
		verMsg = vErr.Error()
	}
	if uErr := r.deps.Dir.MarkBackupRunVerified(runID, now.Unix(), vErr == nil, verMsg); uErr != nil {
		return vErr == nil, verMsg, errors.Join(vErr, uErr)
	}
	return vErr == nil, verMsg, vErr
}

func (r *Runner) downloadAndVerify(ctx context.Context, tgt directory.BackupTarget, run directory.BackupRun) error {
	workDir, err := os.MkdirTemp("", "hermex-verify-*")
	if err != nil {
		return err
	}
	defer removeDirQuiet(workDir)
	store, err := NewObjectStore(tgt)
	if err != nil {
		return err
	}
	localPath := filepath.Join(workDir, "verify.bin")
	if err := store.GetFile(ctx, run.ObjectKey, localPath); err != nil {
		return err
	}
	passphrase := ""
	if run.Encrypted {
		passphrase = tgt.EncryptPassphrase
	}
	return VerifyArtifactFile(localPath, run.SHA256, run.Compression, passphrase)
}

// SlugName converts an arbitrary policy name into a lowercase ASCII path segment.
func SlugName(name string) string {
	var b []byte
	prevDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			// #nosec G115 -- rune is guarded to ASCII range above
			b = append(b, byte(r))
			prevDash = false
			continue
		}
		if !prevDash && len(b) > 0 {
			b = append(b, '-')
			prevDash = true
		}
	}
	s := strings.Trim(string(b), "-")
	if s == "" {
		return "policy"
	}
	return s
}

func removeDirQuiet(dir string) {
	if err := os.RemoveAll(dir); err != nil {
		return
	}
}
