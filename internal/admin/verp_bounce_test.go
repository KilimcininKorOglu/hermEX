package admin

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	mysqldriver "github.com/go-sql-driver/mysql"

	"hermex/internal/directory"
)

func openAdminVERPDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("HERMEX_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("HERMEX_TEST_MYSQL_DSN not set; skipping MariaDB VERP admin test")
	}
	cfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	dbName := cfg.DBName + "_admin_verp"
	cfg.DBName = ""
	boot, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := boot.Exec("DROP DATABASE IF EXISTS `" + dbName + "`"); err != nil {
		t.Fatal(err)
	}
	if _, err := boot.Exec("CREATE DATABASE `" + dbName + "`"); err != nil {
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

func TestVERPBounceAPIUIAndRBAC(t *testing.T) {
	// Source: VERP admin parity spec (unauth 401, domain-admin 403, UI 200, explicit false honored, empty slices are [], mute/reset/prune).
	db := openAdminVERPDB(t)
	dir := directory.NewSQL(db)
	if err := dir.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(dir, fakePaths{root: t.TempDir()}, []byte("0123456789abcdef0123456789abcdef"))
	sysCookie, sysCSRF := seedVERPAdmin(t, dir, srv)

	if st, body := verpReq(t, srv, http.MethodGet, "/admin/verp-bounce/settings", "", "", nil); st != http.StatusUnauthorized {
		t.Fatalf("unauth GET settings = %d: %s", st, body)
	}
	if st, body := verpReq(t, srv, http.MethodGet, "/admin/ui/verp-bounce", sysCookie, "", nil); st != http.StatusOK || !strings.Contains(body, "verp-settings-panel") {
		t.Fatalf("UI GET = %d (len=%d)", st, len(body))
	}
	assertVERPDomainAdminForbidden(t, dir, srv)
	assertVERPAdminLifecycle(t, srv, sysCookie, sysCSRF)
}

func assertVERPDomainAdminForbidden(t *testing.T, dir *directory.SQLDirectory, srv *Server) {
	t.Helper()
	doms, err := dir.ListDomains()
	if err != nil || len(doms) == 0 {
		t.Fatalf("ListDomains = (%v, %v)", doms, err)
	}
	uid, err := dir.CreateUser("domadmin@verp.test", "DomPass!1234", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := dir.GrantAdminRole(uid, directory.AdminDomain, doms[0].ID); err != nil {
		t.Fatal(err)
	}
	cookie, csrf := srv.issueSession("domadmin@verp.test", uid)
	if st, body := verpReq(t, srv, http.MethodGet, "/admin/verp-bounce/settings", cookie, csrf, nil); st != http.StatusForbidden {
		t.Fatalf("domain-admin GET settings = %d: %s", st, body)
	}
}

func assertVERPAdminLifecycle(t *testing.T, srv *Server, cookie, csrf string) {
	t.Helper()
	assertVERPAdminSettingsAndEvents(t, srv, cookie, csrf)
	assertVERPAdminMuteResetPrune(t, srv, cookie, csrf)
}

func assertVERPAdminSettingsAndEvents(t *testing.T, srv *Server, cookie, csrf string) {
	t.Helper()
	if st, body := verpReq(t, srv, http.MethodGet, "/admin/verp-bounce/events", cookie, "", nil); st != http.StatusOK || !strings.Contains(body, `"events":[]`) {
		t.Fatalf("empty events = (%d, %s), want []", st, body)
	}
	if st, body := verpReq(t, srv, http.MethodPut, "/admin/verp-bounce/settings", cookie, csrf, map[string]any{
		"hard_bounce_threshold": 5, "suppress_mail_merge": false, "default_action": "report_only",
	}); st != http.StatusOK || !strings.Contains(body, `"hard_bounce_threshold":5`) || !strings.Contains(body, `"suppress_mail_merge":false`) {
		t.Fatalf("PUT settings = (%d, %s)", st, body)
	}
}

func assertVERPAdminMuteResetPrune(t *testing.T, srv *Server, cookie, csrf string) {
	t.Helper()
	if st, body := verpReq(t, srv, http.MethodPost, "/admin/verp-bounce/members/mute", cookie, csrf, map[string]any{
		"source_type": "mlist", "source_addr": "news@verp.test", "recipient": "bad@ext.test", "muted": true,
	}); st != http.StatusOK || !strings.Contains(body, `"muted":true`) {
		t.Fatalf("POST mute = (%d, %s)", st, body)
	}
	if st, body := verpReq(t, srv, http.MethodPost, "/admin/verp-bounce/members/reset", cookie, csrf, map[string]any{
		"source_type": "mlist", "source_addr": "news@verp.test", "recipient": "bad@ext.test",
	}); st != http.StatusOK || !strings.Contains(body, `"reset":true`) {
		t.Fatalf("POST reset = (%d, %s)", st, body)
	}
	if st, body := verpReq(t, srv, http.MethodPost, "/admin/verp-bounce/prune", cookie, csrf, nil); st != http.StatusOK || !strings.Contains(body, "pruned_envelopes") {
		t.Fatalf("POST prune = (%d, %s)", st, body)
	}
}

func seedVERPAdmin(t *testing.T, dir *directory.SQLDirectory, srv *Server) (string, string) {
	t.Helper()
	if _, err := dir.CreateDomain("verp.test", t.TempDir()); err != nil {
		t.Fatal(err)
	}
	uid, err := dir.CreateUser("sys@verp.test", "SysPass!1234", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := dir.GrantAdminRole(uid, directory.AdminSystem, 0); err != nil {
		t.Fatal(err)
	}
	return srv.issueSession("sys@verp.test", uid)
}

func verpReq(t *testing.T, srv *Server, method, path, cookie, csrf string, payload any) (int, string) {
	t.Helper()
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		body = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, body)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookie})
	}
	if csrf != "" {
		req.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrf})
		req.Header.Set("X-CSRF-Token", csrf)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}
