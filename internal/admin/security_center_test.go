package admin

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"

	"hermex/internal/directory"
)

type adminSecCenterEnv struct {
	db      *sql.DB
	dir     *directory.SQLDirectory
	srv     *Server
	ts      *httptest.Server
	domID   int64
	sysID   int64
	domAdm  int64
	userID  int64
	sentLog *[]string
}

func openAdminSecCenterDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("HERMEX_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("HERMEX_TEST_MYSQL_DSN not set; skipping MariaDB admin security center test")
	}
	cfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	dbName := cfg.DBName + "_admin_seccenter"
	cfg.DBName = ""
	boot, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := boot.Exec("CREATE DATABASE IF NOT EXISTS `" + dbName + "`"); err != nil {
		t.Fatal(err)
	}
	if err := boot.Close(); err != nil {
		t.Fatal(err)
	}
	cfg.DBName = dbName
	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cErr := db.Close(); cErr != nil {
			t.Errorf("close db: %v", cErr)
		}
	})
	return db
}

func setupAdminSecCenterEnv(t *testing.T) adminSecCenterEnv {
	t.Helper()
	db := openAdminSecCenterDB(t)
	dir := directory.NewSQL(db)
	dir.SetKeySecret([]byte("0123456789abcdef0123456789abcdef"))
	if err := dir.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	cleanupAdminSecCenterTables(t, db)
	t.Cleanup(func() { cleanupAdminSecCenterTables(t, db) })

	domID, err := dir.CreateDomain("sec.test", "/tmp/sec")
	if err != nil {
		t.Fatal(err)
	}
	sysID := mustCreateAdminUser(t, dir, "sys@sec.test", "system", 0)
	domAdm := mustCreateAdminUser(t, dir, "dom@sec.test", "domain", domID)
	userID, err := dir.CreateUser("alice@sec.test", "StrongPass!123", "/tmp/sec/alice")
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(dir, fakePaths{root: t.TempDir()}, []byte("0123456789abcdef0123456789abcdef"))
	sent := []string{}
	srv.SetExpiringGrantSender(func(_ context.Context, to string, raw []byte) error {
		sent = append(sent, to+"\n"+string(raw))
		return nil
	}, "sec@sec.test")
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return adminSecCenterEnv{
		db: db, dir: dir, srv: srv, ts: ts,
		domID: domID, sysID: sysID, domAdm: domAdm, userID: userID, sentLog: &sent,
	}
}

func cleanupAdminSecCenterTables(t *testing.T, db *sql.DB) {
	t.Helper()
	for _, q := range []string{
		`DELETE FROM login_history`,
		`DELETE FROM user_security_prefs`,
		`DELETE FROM security_center_settings`,
		`DELETE FROM webmail_sessions`,
		`DELETE FROM admin_sessions`,
		`DELETE FROM app_passwords`,
		`DELETE FROM oauth_grants`,
		`DELETE FROM user_mcp_tokens`,
		`DELETE FROM audit_events`,
		`DELETE FROM admin_roles`,
		`DELETE FROM users`,
		`DELETE FROM domains`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Errorf("cleanup %s: %v", q, err)
		}
	}
}

func TestAdminSecurityCenterRBACSweepAndRevokeAll(t *testing.T) {
	e := setupAdminSecCenterEnv(t)
	sysS, sysC := e.srv.issueSession("sys@sec.test", e.sysID)
	domS, domC := e.srv.issueSession("dom@sec.test", e.domAdm)

	wantStatus(t, authedGET(t, e.ts, "/admin/security-center/settings", "bad"), http.StatusUnauthorized, "unauth GET settings")
	wantStatus(t, authedGET(t, e.ts, "/admin/security-center/settings", domS), http.StatusForbidden, "domain admin GET settings")
	wantStatus(t, jitPutJSON(t, e.ts.URL+"/admin/security-center/settings", domS, domC, `{"retention_days":30}`), http.StatusForbidden, "domain admin PUT settings")
	wantStatus(t, jitPutJSON(t, e.ts.URL+"/admin/security-center/settings", sysS, sysC, `{"retention_days":9999}`), http.StatusBadRequest, "invalid retention")
	wantStatus(t, jitPutJSON(t, e.ts.URL+"/admin/security-center/settings", sysS, sysC, `{"enabled":true,"alert_email_enabled":true,"retention_days":30,"dedup_window_sec":0}`), http.StatusOK, "save valid settings")

	page := wantBody(t, authedGET(t, e.ts, "/admin/ui/security-center", sysS), http.StatusOK, "UI security center")
	wantContains(t, page, `/admin/ui/security-center/settings`, "UI renders policy form")

	now := time.Now().Unix()
	if _, _, err := e.dir.RecordLoginEvent(directory.LoginEventInput{
		Email: "alice@sec.test", Protocol: "webmail", AuthMethod: "password",
		Outcome: directory.LoginOutcomeSuccess, ClientIP: "198.51.100.1", UserAgent: "Chrome/120 Mac OS X", AtUnix: now - 100,
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.dir.RecordLoginEvent(directory.LoginEventInput{
		Email: "alice@sec.test", Protocol: "imap", AuthMethod: "password",
		Outcome: directory.LoginOutcomeSuccess, ClientIP: "203.0.113.5", UserAgent: "Thunderbird/128", AtUnix: now - 50,
	}); err != nil {
		t.Fatal(err)
	}
	hist := wantBody(t, authedGET(t, e.ts, "/admin/security-center/login-history?email=alice@sec.test&alerts_only=1", sysS), http.StatusOK, "list alert history")
	wantContains(t, hist, `"new_device"`, "new device alert listed")

	swBody := wantBody(t, jitPostJSON(t, e.ts.URL+"/admin/security-center/sweep", sysS, sysC, `{}`), http.StatusOK, "run alert sweep")
	wantContains(t, swBody, `"notified":1`, "alert email sent")
	assertDeliveredSecurityAlertMail(t, *e.sentLog)

	if err := e.dir.CreateWebmailSession(directory.WebmailSession{Jti: "wm1", Email: "alice@sec.test", CreatedAt: now, LastActive: now, ExpiresAt: now + 3600}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.dir.CreateAppPassword("alice@sec.test", "Laptop"); err != nil {
		t.Fatal(err)
	}
	revBody := wantBody(t, jitPostJSON(t, e.ts.URL+"/admin/users/alice@sec.test/revoke-all-access", domS, domC, `{}`), http.StatusOK, "domain admin revokes own-domain user")
	var parsed struct {
		Revoked directory.RevokeAllSummary `json:"revoked"`
	}
	if err := json.Unmarshal([]byte(revBody), &parsed); err != nil {
		t.Fatalf("decode revoke response: %v", err)
	}
	if parsed.Revoked.WebmailSessions != 1 || parsed.Revoked.AppPasswords != 1 {
		t.Fatalf("unexpected revoke summary: %+v", parsed.Revoked)
	}
}

func assertDeliveredSecurityAlertMail(t *testing.T, sentLog []string) {
	t.Helper()
	if len(sentLog) != 1 {
		t.Fatalf("unexpected sent alert count: %d", len(sentLog))
	}
	msg := sentLog[0]
	for _, want := range []string{"alice@sec.test", `From: "hermEX" <notifications@sec.test>`, "Auto-Submitted: auto-generated", "Message-ID: <", "Date:", "multipart/alternative"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("missing %q in delivered security alert:\n%s", want, msg)
		}
	}
	if strings.Contains(msg, ">>") || strings.Contains(msg, "new_device") {
		t.Fatalf("unexpected raw header or token in delivered security alert:\n%s", msg)
	}
}
