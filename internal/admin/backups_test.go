package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"hermex/internal/backup"
	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

type fakeBackupExec struct {
	dir Directory
}

func (e *fakeBackupExec) RunPolicy(_ context.Context, policyID int64, triggerKind string) (directory.BackupRun, error) {
	pol, ok, err := e.dir.GetBackupPolicy(policyID)
	if err != nil || !ok {
		return directory.BackupRun{}, err
	}
	now := time.Now().UTC()
	id, err := e.dir.InsertBackupRun(directory.BackupRun{
		PolicyID: pol.ID, PolicyName: pol.Name, TargetID: pol.TargetID,
		Scope: pol.Scope, TriggerKind: triggerKind, Status: "succeeded",
		ObjectKey: "pol/test.tar.zst", SHA256: "abc", SizeBytes: 123,
		StartedAt: now.Unix(), FinishedAt: now.Unix(),
	})
	if err != nil {
		return directory.BackupRun{}, err
	}
	r, _, err := e.dir.GetBackupRun(id)
	return r, err
}

func (e *fakeBackupExec) VerifyRun(_ context.Context, runID int64) (bool, string, error) {
	if err := e.dir.MarkBackupRunVerified(runID, time.Now().UTC().Unix(), true, ""); err != nil {
		return false, err.Error(), err
	}
	return true, "", nil
}

func (e *fakeBackupExec) RunRestoreDrill(_ context.Context, runID int64, triggerKind string) (directory.BackupRestoreDrill, error) {
	run, ok, err := e.dir.GetBackupRun(runID)
	if err != nil || !ok {
		return directory.BackupRestoreDrill{}, err
	}
	now := time.Now().UTC().Unix()
	id, err := e.dir.InsertBackupRestoreDrill(directory.BackupRestoreDrill{
		RunID: run.ID, PolicyID: run.PolicyID, PolicyName: run.PolicyName,
		TargetID: run.TargetID, TargetName: run.TargetName, Scope: run.Scope,
		TriggerKind: triggerKind, Status: "passed", DBChecked: true,
		DBTablesVerified: 10, DBRowsVerified: 200, MailboxesChecked: 1, MailboxesPassed: 1,
		FoldersChecked: 6, ItemsChecked: 2, CalendarItemsChecked: 1,
		DurationMs: 25, SummaryJSON: `{"ok":true}`, StartedAt: now, FinishedAt: now,
	})
	if err != nil {
		return directory.BackupRestoreDrill{}, err
	}
	dr, _, err := e.dir.GetBackupRestoreDrill(id)
	return dr, err
}

func (e *fakeBackupExec) InspectRunMailboxes(_ context.Context, _ int64) ([]backup.BackupMailboxEntry, error) {
	return []backup.BackupMailboxEntry{{Label: "mail/user/test/alice", Email: "alice@test"}}, nil
}

func (e *fakeBackupExec) BrowseRunMailbox(_ context.Context, _ int64, mailbox string, _ int64, _, _ string, _ int) (backup.BackupBrowseResult, error) {
	return backup.BackupBrowseResult{
		Mailbox: mailbox,
		Folders: []objectstore.BackupFolderEntry{{ID: 13, DisplayName: "Inbox", Path: "Inbox", Kind: "mail", ItemCount: 1}},
		Items:   []objectstore.BackupItemSummary{{MessageID: 42, FolderID: 13, FolderPath: "Inbox", Kind: "mail", Subject: "Lost Mail"}},
	}, nil
}

func (e *fakeBackupExec) RestoreRunItems(_ context.Context, runID int64, actor string, req BackupItemRestoreRequest) (directory.BackupItemRestore, error) {
	rec := directory.BackupItemRestore{
		RunID: runID, SourceMailbox: req.SourceMailbox, TargetMailbox: req.TargetMailbox,
		RestoreMode: req.Mode, DestinationMode: req.DestinationMode, DestinationFolder: req.DestinationFolder,
		RequestedCount: len(req.MessageIDs), RestoredCount: len(req.MessageIDs),
		Actor: actor, Status: "succeeded", CreatedAt: time.Now().UTC().Unix(),
	}
	if req.Mode == objectstore.RestoreModeFolder {
		rec.RequestedCount = 1
		rec.RestoredCount = 1
	}
	id, err := e.dir.InsertBackupItemRestore(rec)
	if err != nil {
		return rec, err
	}
	rec.ID = id
	return rec, nil
}

func TestBackupTargetPolicyAPIRedactionSSRFAndRBAC(t *testing.T) {
	d := newObsFakeDir(directory.AdminRole{Role: directory.AdminSystem})
	srv, _ := newObsTestServer(t, d)
	srv.SetBackupExecutor(&fakeBackupExec{dir: d})
	h := srv.Handler()
	tok, csrf := makeObsAdminSession(t, srv, "admin@test", d.uid)

	recSSRF := doBackupJSON(t, h, http.MethodPost, "/admin/backups/targets", tok, csrf, map[string]any{
		"name": "internal-s3", "kind": "s3",
		"s3_endpoint": "http://127.0.0.1:9000", "s3_bucket": "b",
		"s3_access_key": "ak", "s3_secret_key": "sk", "allow_internal": false,
	})
	if recSSRF.Code != http.StatusBadRequest {
		t.Fatalf("SSRF target status = %d, want 400: %s", recSSRF.Code, recSSRF.Body.String())
	}

	localDir := t.TempDir()
	recCreate := doBackupJSON(t, h, http.MethodPost, "/admin/backups/targets", tok, csrf, map[string]any{
		"name": "local-enc", "kind": "local", "local_path": localDir,
		"encrypt_enabled": true, "encrypt_passphrase": "very-secret-passphrase",
	})
	if recCreate.Code != http.StatusCreated {
		t.Fatalf("create target = %d: %s", recCreate.Code, recCreate.Body.String())
	}
	if strings.Contains(recCreate.Body.String(), "very-secret-passphrase") {
		t.Fatal("passphrase leaked in target API response")
	}
	created := mustUnmarshalJSON[struct {
		ID                   int64 `json:"id"`
		EncryptPassphraseSet bool  `json:"encrypt_passphrase_set"`
	}](t, recCreate.Body.String())
	if !created.EncryptPassphraseSet {
		t.Fatal("encrypt_passphrase_set = false, want true")
	}

	recTest := doBackupJSON(t, h, http.MethodPost, "/admin/backups/targets/"+strconv.FormatInt(created.ID, 10)+"/test", tok, csrf, nil)
	if recTest.Code != http.StatusOK {
		t.Fatalf("test target = %d: %s", recTest.Code, recTest.Body.String())
	}

	verifyPolicyAndRunAPI(t, h, tok, csrf, created.ID)
	verifyBackupPrometheusAndUI(t, h, tok, csrf)
	verifyReadOnlyBackupRBAC(t)
}

func verifyPolicyAndRunAPI(t *testing.T, h http.Handler, tok, csrf string, targetID int64) {
	t.Helper()
	recPol := doBackupJSON(t, h, http.MethodPost, "/admin/backups/policies", tok, csrf, map[string]any{
		"name": "daily-full", "target_id": targetID, "scope": "full",
		"compression": "zstd", "schedule_preset": "daily", "timezone": "Europe/Istanbul",
		"retention_mode": "gfs", "gfs_daily": 7, "gfs_weekly": 4, "gfs_monthly": 6,
	})
	if recPol.Code != http.StatusCreated {
		t.Fatalf("create policy = %d: %s", recPol.Code, recPol.Body.String())
	}
	pol := mustUnmarshalJSON[directory.BackupPolicy](t, recPol.Body.String())
	if pol.NextRunAt <= 0 {
		t.Fatalf("NextRunAt = %d, want > 0", pol.NextRunAt)
	}
	recRun := doBackupJSON(t, h, http.MethodPost, "/admin/backups/policies/"+strconv.FormatInt(pol.ID, 10)+"/run", tok, csrf, nil)
	if recRun.Code != http.StatusOK {
		t.Fatalf("run policy = %d: %s", recRun.Code, recRun.Body.String())
	}
	recRuns := doBackupJSON(t, h, http.MethodGet, "/admin/backups/runs", tok, csrf, nil)
	if recRuns.Code != http.StatusOK || !strings.Contains(recRuns.Body.String(), "daily-full") {
		t.Fatalf("list runs = %d: %s", recRuns.Code, recRuns.Body.String())
	}
	runObj := mustUnmarshalJSON[directory.BackupRun](t, recRun.Body.String())
	verifyDrillAndItemRestoreAPI(t, h, tok, csrf, runObj.ID)
}

func verifyDrillAndItemRestoreAPI(t *testing.T, h http.Handler, tok, csrf string, runID int64) {
	t.Helper()
	base := "/admin/backups/runs/" + strconv.FormatInt(runID, 10)
	verifyDrillEndpoints(t, h, tok, csrf, base)
	verifyItemRestoreEndpoints(t, h, tok, csrf, base)
}

func verifyDrillEndpoints(t *testing.T, h http.Handler, tok, csrf, base string) {
	t.Helper()
	recDrill := doBackupJSON(t, h, http.MethodPost, base+"/drill", tok, csrf, nil)
	if recDrill.Code != http.StatusOK {
		t.Fatalf("run drill = %d: %s", recDrill.Code, recDrill.Body.String())
	}
	dr := mustUnmarshalJSON[directory.BackupRestoreDrill](t, recDrill.Body.String())
	if dr.Status != "passed" {
		t.Fatalf("drill status = %q, want passed", dr.Status)
	}
	if rec := doBackupJSON(t, h, http.MethodGet, "/admin/backups/drills/"+strconv.FormatInt(dr.ID, 10), tok, csrf, nil); rec.Code != http.StatusOK {
		t.Fatalf("get drill = %d: %s", rec.Code, rec.Body.String())
	}
}

func verifyItemRestoreEndpoints(t *testing.T, h http.Handler, tok, csrf, base string) {
	t.Helper()
	if rec := doBackupJSON(t, h, http.MethodGet, base+"/mailboxes", tok, csrf, nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "alice@test") {
		t.Fatalf("list run mailboxes = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doBackupJSON(t, h, http.MethodGet, base+"/browse?mailbox=alice@test", tok, csrf, nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Lost Mail") {
		t.Fatalf("browse run = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doBackupJSON(t, h, http.MethodPost, base+"/restore-items", tok, csrf, map[string]any{"source_mailbox": "alice@test", "mode": "items"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("empty message_ids status = %d, want 400", rec.Code)
	}
	recRest := doBackupJSON(t, h, http.MethodPost, base+"/restore-items", tok, csrf, map[string]any{
		"source_mailbox": "alice@test", "mode": "items", "message_ids": []int64{42},
		"destination_mode": "recovery_folder", "destination_folder": "RestoredSet",
	})
	if recRest.Code != http.StatusOK {
		t.Fatalf("restore items = %d: %s", recRest.Code, recRest.Body.String())
	}
	if rec := doBackupJSON(t, h, http.MethodGet, "/admin/backups/restores", tok, csrf, nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "RestoredSet") {
		t.Fatalf("list restores = %d: %s", rec.Code, rec.Body.String())
	}
}

func verifyBackupPrometheusAndUI(t *testing.T, h http.Handler, tok, csrf string) {
	t.Helper()
	recMetrics := doBackupJSON(t, h, http.MethodGet, "/admin/metrics", tok, csrf, nil)
	if recMetrics.Code != http.StatusOK || !strings.Contains(recMetrics.Body.String(), "hermex_backup_drill_last_status") {
		t.Fatalf("/admin/metrics missing backup drill gauge: status=%d", recMetrics.Code)
	}
	recPage := doBackupJSON(t, h, http.MethodGet, "/admin/ui/backups", tok, csrf, nil)
	if recPage.Code != http.StatusOK || !strings.Contains(recPage.Body.String(), "daily-full") {
		t.Fatalf("GET /admin/ui/backups = %d", recPage.Code)
	}
	form := url.Values{"name": {"ui-local"}, "kind": {"local"}, "local_path": {t.TempDir()}, "enabled": {"on"}}
	req := httptest.NewRequest(http.MethodPost, "/admin/ui/backups/targets", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set(csrfHeader, csrf)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
	req.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrf})
	recUI := httptest.NewRecorder()
	h.ServeHTTP(recUI, req)
	if recUI.Code != http.StatusOK || !strings.Contains(recUI.Body.String(), "ui-local") {
		t.Fatalf("POST /admin/ui/backups/targets = %d: %s", recUI.Code, recUI.Body.String())
	}
}

func verifyReadOnlyBackupRBAC(t *testing.T) {
	t.Helper()
	roDir := newObsFakeDir()
	roDir.perms = []directory.Permission{{Name: directory.PermSystemAdminRO}}
	roSrv, _ := newObsTestServer(t, roDir)
	roH := roSrv.Handler()
	roTok, roCSRF := makeObsAdminSession(t, roSrv, "ro@test", roDir.uid)
	if rec := doBackupJSON(t, roH, http.MethodGet, "/admin/backups/targets", roTok, roCSRF, nil); rec.Code != http.StatusOK {
		t.Fatalf("RO GET targets = %d, want 200", rec.Code)
	}
	if rec := doBackupJSON(t, roH, http.MethodPost, "/admin/backups/targets", roTok, roCSRF, map[string]any{"name": "x", "kind": "local", "local_path": "/tmp"}); rec.Code != http.StatusForbidden {
		t.Fatalf("RO POST target = %d, want 403", rec.Code)
	}
	if rec := doBackupJSON(t, roH, http.MethodGet, "/admin/backups/drills", roTok, roCSRF, nil); rec.Code != http.StatusOK {
		t.Fatalf("RO GET drills = %d, want 200", rec.Code)
	}
	if rec := doBackupJSON(t, roH, http.MethodPost, "/admin/backups/runs/1/drill", roTok, roCSRF, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("RO POST drill = %d, want 403", rec.Code)
	}
	if rec := doBackupJSON(t, roH, http.MethodPost, "/admin/backups/runs/1/restore-items", roTok, roCSRF, map[string]any{"source_mailbox": "alice@test", "mode": "items", "message_ids": []int64{1}}); rec.Code != http.StatusForbidden {
		t.Fatalf("RO POST restore-items = %d, want 403", rec.Code)
	}
}

func doBackupJSON(t *testing.T, h http.Handler, method, path, cookieTok, csrfTok string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if csrfTok != "" {
		req.Header.Set(csrfHeader, csrfTok)
		req.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrfTok})
	}
	if cookieTok != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookieTok})
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}
