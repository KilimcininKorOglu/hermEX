package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

func TestSQLiteMaintenanceRESTAndRBAC(t *testing.T) {
	root := t.TempDir()
	mbDir := root + "/alice"
	st, err := objectstore.Open(mbDir)
	mustNoErr(t, err, "open mailbox")
	if _, err := st.AppendMessage(1, []byte("Subject: test\r\nFrom: a@x.test\r\nTo: b@x.test\r\n\r\nhello"), time.Now(), 0); err != nil {
		t.Fatalf("AppendMessage: %v", err)
	}
	mustNoErr(t, st.Close(), "close mailbox")

	sysDir := &fakeDir{
		authOK: true, uid: 1,
		roles:    []directory.AdminRole{{Role: directory.AdminSystem}},
		maildirs: []string{mbDir},
	}
	ts := adminServer(t, sysDir)
	sess, csrf := loginCookies(t, ts)

	assertSQLiteMaintSettingsREST(t, ts, sess, csrf)
	assertSQLiteMaintRunLifecycleREST(t, ts, sess, csrf)

	roDir := &fakeDir{
		authOK: true, uid: 2,
		perms: []directory.Permission{{Name: directory.PermSystemAdminRO}},
	}
	roTS := adminServer(t, roDir)
	roSess, roCSRF := loginCookies(t, roTS)
	wantStatus(t, authedGET(t, roTS, "/admin/sqlite-maintenance/settings", roSess), http.StatusOK, "ro get settings")
	wantStatus(t, authedJSON(t, roTS, http.MethodPut, "/admin/sqlite-maintenance/settings", `{"enabled":true,"interval_minutes":60,"wal_checkpoint_mode":"passive","retention_days":30}`, roSess, roCSRF), http.StatusForbidden, "ro put settings")
	wantStatus(t, authedJSON(t, roTS, http.MethodPost, "/admin/sqlite-maintenance/run", `{}`, roSess, roCSRF), http.StatusForbidden, "ro run")
}

func assertSQLiteMaintSettingsREST(t *testing.T, ts *httptest.Server, sess, csrf string) {
	t.Helper()
	body := wantBody(t, authedGET(t, ts, "/admin/sqlite-maintenance/settings", sess), http.StatusOK, "get default settings")
	if !strings.Contains(body, `"wal_checkpoint_mode":"passive"`) || !strings.Contains(body, `"enabled":false`) {
		t.Fatalf("unexpected defaults: %s", body)
	}
	wantStatus(t, authedJSON(t, ts, http.MethodPut, "/admin/sqlite-maintenance/settings", `{"enabled":true,"interval_minutes":1,"wal_checkpoint_mode":"bogus","retention_days":30}`, sess, csrf), http.StatusBadRequest, "bad settings")
	putBody := wantBody(t, authedJSON(t, ts, http.MethodPut, "/admin/sqlite-maintenance/settings", `{"enabled":true,"interval_minutes":120,"wal_checkpoint_mode":"passive","check_content_files":true,"retention_days":15}`, sess, csrf), http.StatusOK, "put valid settings")
	if !strings.Contains(putBody, `"interval_minutes":120`) {
		t.Fatalf("unexpected saved settings: %s", putBody)
	}
}

func assertSQLiteMaintRunLifecycleREST(t *testing.T, ts *httptest.Server, sess, csrf string) {
	t.Helper()
	empty := wantBody(t, authedGET(t, ts, "/admin/sqlite-maintenance/runs", sess), http.StatusOK, "empty runs")
	if !strings.Contains(empty, `"runs":[]`) {
		t.Fatalf("expected non-nil empty runs list, got %s", empty)
	}
	wantStatus(t, authedGET(t, ts, "/admin/sqlite-maintenance/runs?status=bogus", sess), http.StatusBadRequest, "bad status filter")
	raw := wantBody(t, authedJSON(t, ts, http.MethodPost, "/admin/sqlite-maintenance/run", `{"wal_checkpoint_mode":"passive"}`, sess, csrf), http.StatusOK, "run maintenance")
	var resp struct {
		Runs []directory.SQLiteMaintenanceRun `json:"runs"`
	}
	if err := json.Unmarshal([]byte(raw), &resp); err != nil || len(resp.Runs) != 1 || resp.Runs[0].MailboxesChecked != 1 {
		t.Fatalf("unexpected run response: %s (%v)", raw, err)
	}
	id := resp.Runs[0].ID
	wantStatus(t, authedGET(t, ts, "/admin/sqlite-maintenance/runs/"+itoa64(id), sess), http.StatusOK, "show run")
	wantStatus(t, authedJSON(t, ts, http.MethodDelete, "/admin/sqlite-maintenance/runs/"+itoa64(id), "", sess, csrf), http.StatusOK, "delete run")
	wantStatus(t, authedGET(t, ts, "/admin/sqlite-maintenance/runs/"+itoa64(id), sess), http.StatusNotFound, "show deleted run")
}

func TestUIMailboxFailuresShowsSQLiteMaintWithoutLogs(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 1, roles: []directory.AdminRole{{Role: directory.AdminSystem}}}
	ts := adminServer(t, d)
	sess, csrf := loginCookies(t, ts)

	body := wantBody(t, authedGET(t, ts, "/admin/ui/mailbox-failures", sess), http.StatusOK, "ui page without logs")
	if !strings.Contains(body, "sqlite-maint-panel") || !strings.Contains(body, "not configured") {
		t.Fatalf("expected both sqlite maintenance panel and disabled log note: %s", body)
	}
	form := "enabled=1&interval_minutes=90&wal_checkpoint_mode=passive&check_content_files=1&retention_days=20"
	req := newRequest(t, http.MethodPost, ts.URL+"/admin/ui/sqlite-maintenance/settings", bytes.NewBufferString(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-CSRF-Token", csrf)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sess})
	req.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrf})
	resp, err := http.DefaultClient.Do(req)
	mustNoErr(t, err, "ui save settings")
	resBody := wantBody(t, resp, http.StatusOK, "ui save settings")
	if !strings.Contains(resBody, "90") {
		t.Fatalf("expected updated interval 90 in response: %s", resBody)
	}
}

func authedJSON(t *testing.T, ts *httptest.Server, method, path, body, sess, csrf string) *http.Response {
	t.Helper()
	req := newRequest(t, method, ts.URL+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", csrf)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sess})
	req.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrf})
	resp, err := http.DefaultClient.Do(req)
	mustNoErr(t, err, method+" "+path)
	return resp
}
