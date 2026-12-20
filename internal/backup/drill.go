package backup

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
)

// Restore drill schedule modes.
const (
	DrillDisabled    = "disabled"
	DrillAfterBackup = "after_backup"
	DrillWeekly      = "weekly"
	DrillMonthly     = "monthly"
)

// ValidDrillMode reports whether mode is a supported restore drill schedule mode.
func ValidDrillMode(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case DrillDisabled, DrillAfterBackup, DrillWeekly, DrillMonthly:
		return true
	default:
		return false
	}
}

// ComputeNextDrillRun computes the next scheduled UTC Unix timestamp for weekly/monthly drills.
func ComputeNextDrillRun(mode string, after time.Time) int64 {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case DrillWeekly:
		return after.UTC().Add(7 * 24 * time.Hour).Unix()
	case DrillMonthly:
		return after.UTC().AddDate(0, 1, 0).Unix()
	default:
		return 0
	}
}

type drillSummary struct {
	SQLTables     int      `json:"sql_tables,omitempty"`
	SQLRows       int64    `json:"sql_rows,omitempty"`
	SampleExports int      `json:"sample_exports"`
	Mailboxes     []string `json:"mailboxes,omitempty"`
	Failures      []string `json:"failures,omitempty"`
}

// VerifySQLDumpIsolated parses a MariaDB logical dump file without touching any live
// database. It validates quote balance, statement framing, clean EOF, and presence
// of core directory tables while counting CREATE TABLE and INSERT INTO rows.
func VerifySQLDumpIsolated(sqlPath string) (int, int64, error) {
	// #nosec G304 -- sqlPath lives inside an isolated temporary drill extraction directory
	f, err := os.Open(sqlPath)
	if err != nil {
		return 0, 0, fmt.Errorf("backup drill: open sql dump: %w", err)
	}
	defer closeBodyQuiet(f)
	return scanSQLDumpStream(f)
}

func scanSQLDumpStream(f *os.File) (int, int64, error) {
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 64*1024*1024)
	st := sqlDumpScanState{coreSeen: map[string]bool{}}
	for sc.Scan() {
		line := sc.Bytes()
		if !st.inStr && isCommentOrEmpty(line) {
			continue
		}
		consumeSQLDumpLine(line, &st)
	}
	if err := sc.Err(); err != nil {
		return st.tables, st.rows, fmt.Errorf("backup drill: scan sql dump: %w", err)
	}
	if st.inStr {
		return st.tables, st.rows, errors.New("backup drill: sql dump ended inside quoted string (truncated)")
	}
	if len(bytes.TrimSpace(st.stmt)) > 0 {
		return st.tables, st.rows, errors.New("backup drill: sql dump has unterminated trailing statement")
	}
	return st.tables, st.rows, validateSQLDumpCore(st)
}

type sqlDumpScanState struct {
	stmt     []byte
	inStr    bool
	esc      bool
	tables   int
	rows     int64
	coreSeen map[string]bool
}

func consumeSQLDumpLine(line []byte, st *sqlDumpScanState) {
	consumeSQLLine(line, &st.stmt, &st.inStr, &st.esc)
	if !st.inStr && endsWithSemicolon(st.stmt) {
		inspectCompletedSQLStmt(string(st.stmt), st)
		st.stmt = st.stmt[:0]
	}
}

func inspectCompletedSQLStmt(raw string, st *sqlDumpScanState) {
	trimmed := strings.TrimSpace(raw)
	upper := strings.ToUpper(trimmed)
	if strings.HasPrefix(upper, "CREATE TABLE") {
		st.tables++
		recordCoreTableName(trimmed, st.coreSeen)
		return
	}
	if strings.HasPrefix(upper, "INSERT INTO") {
		st.rows += countInsertTuples(trimmed)
	}
}

func recordCoreTableName(stmt string, seen map[string]bool) {
	lower := strings.ToLower(stmt)
	for _, tbl := range []string{"domains", "users", "schema_migrations"} {
		if strings.Contains(lower, "`"+tbl+"`") || strings.Contains(lower, " "+tbl+"(") || strings.Contains(lower, " "+tbl+" ") {
			seen[tbl] = true
		}
	}
}

type tupleScanner struct {
	inStr bool
	esc   bool
	depth int
	count int64
}

func (ts *tupleScanner) step(b byte) {
	if ts.esc {
		ts.esc = false
		return
	}
	if ts.inStr {
		switch b {
		case '\\':
			ts.esc = true
		case '\'':
			ts.inStr = false
		}
		return
	}
	if b == '\'' {
		ts.inStr = true
		return
	}
	ts.stepParen(b)
}

func (ts *tupleScanner) stepParen(b byte) {
	if b == '(' {
		if ts.depth == 0 {
			ts.count++
		}
		ts.depth++
	} else if b == ')' && ts.depth > 0 {
		ts.depth--
	}
}

func countInsertTuples(stmt string) int64 {
	idx := strings.Index(strings.ToUpper(stmt), "VALUES")
	if idx < 0 {
		return 0
	}
	var ts tupleScanner
	for _, b := range []byte(stmt[idx+6:]) {
		ts.step(b)
	}
	return ts.count
}

func validateSQLDumpCore(st sqlDumpScanState) error {
	if st.tables == 0 {
		return errors.New("backup drill: sql dump contains no CREATE TABLE statements")
	}
	for _, tbl := range []string{"domains", "users", "schema_migrations"} {
		if !st.coreSeen[tbl] {
			return fmt.Errorf("backup drill: sql dump missing core table %q", tbl)
		}
	}
	return nil
}

// RunRestoreDrill downloads runID into an isolated temporary directory, validates
// the SQL dump (if included) without touching live MariaDB, restores every mailbox
// snapshot into an isolated scratch path via objectstore.Restore, verifies sample
// folder/message/export reads, cleans up all temp files, and persists the result.
func (r *Runner) RunRestoreDrill(ctx context.Context, runID int64, triggerKind string, now time.Time) (directory.BackupRestoreDrill, error) {
	run, tgt, err := r.loadDrillRunAndTarget(runID)
	if err != nil {
		return directory.BackupRestoreDrill{}, err
	}
	drill := directory.BackupRestoreDrill{
		RunID:       run.ID,
		PolicyID:    run.PolicyID,
		PolicyName:  run.PolicyName,
		TargetID:    tgt.ID,
		TargetName:  tgt.Name,
		Scope:       run.Scope,
		TriggerKind: normalizeDrillTrigger(triggerKind),
		Status:      "running",
		StartedAt:   now.Unix(),
	}
	drillID, err := r.deps.Dir.InsertBackupRestoreDrill(drill)
	if err != nil {
		return directory.BackupRestoreDrill{}, err
	}
	drill.ID = drillID

	startWall := time.Now()
	sum, runErr := r.executeRestoreDrill(ctx, tgt, run, &drill)
	r.finishRestoreDrill(&drill, sum, runErr, startWall, now)
	return drill, runErr
}

func normalizeDrillTrigger(raw string) string {
	t := strings.ToLower(strings.TrimSpace(raw))
	if t == "" {
		return "manual"
	}
	return t
}

func (r *Runner) loadDrillRunAndTarget(runID int64) (directory.BackupRun, directory.BackupTarget, error) {
	run, ok, err := r.deps.Dir.GetBackupRun(runID)
	if err != nil {
		return directory.BackupRun{}, directory.BackupTarget{}, err
	}
	if !ok {
		return directory.BackupRun{}, directory.BackupTarget{}, fmt.Errorf("backup: run %d not found", runID)
	}
	if run.ObjectKey == "" || run.Status == "pruned" || run.Status == "failed" {
		return directory.BackupRun{}, directory.BackupTarget{}, fmt.Errorf("backup: run %d has no restorable artifact (status=%s)", runID, run.Status)
	}
	tgt, ok, err := r.deps.Dir.GetBackupTarget(run.TargetID)
	if err != nil {
		return directory.BackupRun{}, directory.BackupTarget{}, err
	}
	if !ok {
		return directory.BackupRun{}, directory.BackupTarget{}, fmt.Errorf("backup: target %d not found", run.TargetID)
	}
	return run, tgt, nil
}

func (r *Runner) executeRestoreDrill(ctx context.Context, tgt directory.BackupTarget, run directory.BackupRun, drill *directory.BackupRestoreDrill) (drillSummary, error) {
	workDir, err := os.MkdirTemp("", "hermex-drill-*")
	if err != nil {
		return drillSummary{}, err
	}
	defer removeDirQuiet(workDir)

	extractDir, err := r.unpackRunToIsolatedDir(ctx, tgt, run, workDir)
	if err != nil {
		return drillSummary{}, err
	}
	var sum drillSummary
	if err := r.drillVerifyScope(extractDir, workDir, run.Scope, drill, &sum); err != nil {
		return sum, err
	}
	return sum, nil
}

func (r *Runner) drillVerifyScope(extractDir, workDir, scope string, drill *directory.BackupRestoreDrill, sum *drillSummary) error {
	sc := strings.ToLower(strings.TrimSpace(scope))
	if sc == ScopeDB || sc == ScopeFull {
		sqlPath := filepath.Join(extractDir, "db", "email.sql")
		drill.DBChecked = true
		tables, rows, err := VerifySQLDumpIsolated(sqlPath)
		drill.DBTablesVerified = tables
		drill.DBRowsVerified = rows
		sum.SQLTables, sum.SQLRows = tables, rows
		if err != nil {
			sum.Failures = append(sum.Failures, err.Error())
			return err
		}
	}
	if sc == ScopeMail || sc == ScopeFull {
		return drillVerifyMailboxes(extractDir, workDir, drill, sum)
	}
	return nil
}

func drillVerifyMailboxes(extractDir, workDir string, drill *directory.BackupRestoreDrill, sum *drillSummary) error {
	maildirs, err := discoverMailboxSnapshots(extractDir)
	if err != nil {
		return err
	}
	if len(maildirs) == 0 {
		msg := "backup drill: no mailbox snapshots found in archive"
		sum.Failures = append(sum.Failures, msg)
		return errors.New(msg)
	}
	var firstErr error
	for i, md := range maildirs {
		drill.MailboxesChecked++
		sum.Mailboxes = append(sum.Mailboxes, relMailboxLabel(extractDir, md))
		dst := filepath.Join(workDir, fmt.Sprintf("restore-box-%d", i))
		err := verifyOneMailboxRestore(md, dst, drill, sum)
		removeDirQuiet(dst)
		if err != nil {
			sum.Failures = append(sum.Failures, relMailboxLabel(extractDir, md)+": "+err.Error())
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		drill.MailboxesPassed++
	}
	return firstErr
}

func verifyOneMailboxRestore(snapDir, isolatedDst string, drill *directory.BackupRestoreDrill, sum *drillSummary) error {
	if _, err := objectstore.Restore(snapDir, isolatedDst); err != nil {
		return err
	}
	st, err := objectstore.OpenExisting(isolatedDst)
	if err != nil {
		return err
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			sum.Failures = append(sum.Failures, "close restored store: "+cErr.Error())
		}
	}()
	return inspectRestoredMailbox(st, drill, sum)
}

func inspectRestoredMailbox(st *objectstore.Store, drill *directory.BackupRestoreDrill, sum *drillSummary) error {
	folders, err := st.InspectBackupFolders()
	if err != nil {
		return err
	}
	drill.FoldersChecked += len(folders)
	sampled := false
	for _, f := range folders {
		drill.ItemsChecked += f.ItemCount
		if f.Kind == "calendar" {
			drill.CalendarItemsChecked += f.ItemCount
		}
		if sampled || f.ItemCount == 0 || f.Kind != "mail" {
			continue
		}
		if sErr := verifySampleMailExport(st, f.ID); sErr != nil {
			return sErr
		}
		sum.SampleExports++
		sampled = true
	}
	return nil
}

func verifySampleMailExport(st *objectstore.Store, folderID int64) error {
	objs, err := st.ListFolderObjects(folderID)
	if err != nil || len(objs) == 0 {
		return err
	}
	msg, err := st.OpenMessage(objs[0].ID)
	if err != nil {
		return err
	}
	_, err = oxcmail.Export(msg, st.ExportOptions())
	return err
}

func (r *Runner) unpackRunToIsolatedDir(ctx context.Context, tgt directory.BackupTarget, run directory.BackupRun, workDir string) (string, error) {
	store, err := NewObjectStore(tgt)
	if err != nil {
		return "", err
	}
	localArt := filepath.Join(workDir, "artifact.bin")
	if err := store.GetFile(ctx, run.ObjectKey, localArt); err != nil {
		return "", err
	}
	if err := verifyFileSHA256(localArt, run.SHA256); err != nil {
		return "", err
	}
	extractDir := filepath.Join(workDir, "extract")
	passphrase := ""
	if run.Encrypted {
		passphrase = tgt.EncryptPassphrase
	}
	if err := UnpackArchive(localArt, extractDir, run.Compression, passphrase); err != nil {
		return "", err
	}
	if err := unpackNestedPodArchives(extractDir); err != nil {
		return "", err
	}
	return extractDir, nil
}

func unpackNestedPodArchives(extractDir string) error {
	mailRoot := filepath.Join(extractDir, "mail")
	entries, err := os.ReadDir(mailRoot)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "pod-") || !strings.HasSuffix(e.Name(), ".tar.gz") {
			continue
		}
		podName := strings.TrimSuffix(e.Name(), ".tar.gz")
		podDir := filepath.Join(mailRoot, "extracted-"+podName)
		if err := UnpackArchive(filepath.Join(mailRoot, e.Name()), podDir, CompressGzip, ""); err != nil {
			return fmt.Errorf("backup: unpack nested %s: %w", e.Name(), err)
		}
	}
	return nil
}

func discoverMailboxSnapshots(root string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, wErr error) error {
		if wErr != nil || d.IsDir() || d.Name() != "objects.sqlite3" {
			return wErr
		}
		out = append(out, filepath.Dir(p))
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(out)
	return out, nil
}

func relMailboxLabel(root, md string) string {
	rel, err := filepath.Rel(root, md)
	if err != nil {
		return filepath.Base(md)
	}
	return filepath.ToSlash(rel)
}

func (r *Runner) finishRestoreDrill(drill *directory.BackupRestoreDrill, sum drillSummary, runErr error, startWall time.Time, now time.Time) {
	drill.DurationMs = time.Since(startWall).Milliseconds()
	drill.FinishedAt = now.Unix()
	if runErr != nil {
		drill.Status = "failed"
		drill.ErrorMessage = runErr.Error()
	} else {
		drill.Status = "passed"
	}
	raw, mErr := json.Marshal(sum)
	if mErr == nil {
		drill.SummaryJSON = string(raw)
	}
	if fErr := r.deps.Dir.FinishBackupRestoreDrill(*drill); fErr != nil && runErr == nil {
		drill.ErrorMessage = fErr.Error()
	}
	if pol, ok, pErr := r.deps.Dir.GetBackupPolicy(drill.PolicyID); pErr == nil && ok {
		nextAt := ComputeNextDrillRun(pol.DrillMode, now)
		if uErr := r.deps.Dir.UpdateBackupPolicyDrillState(pol.ID, nextAt, drill.FinishedAt, drill.Status, drill.ErrorMessage); uErr != nil && runErr == nil {
			drill.ErrorMessage = uErr.Error()
		}
	}
}
