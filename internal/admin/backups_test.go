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

	"hermex/internal/directory"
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
}

func verifyBackupPrometheusAndUI(t *testing.T, h http.Handler, tok, csrf string) {
	t.Helper()
	recMetrics := doBackupJSON(t, h, http.MethodGet, "/admin/metrics", tok, csrf, nil)
	if recMetrics.Code != http.StatusOK || !strings.Contains(recMetrics.Body.String(), "hermex_backup_policies_enabled") {
		t.Fatalf("/admin/metrics missing backup gauge: status=%d", recMetrics.Code)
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
