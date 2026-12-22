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

func openAdminMailboxAuditDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("HERMEX_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("HERMEX_TEST_MYSQL_DSN not set; skipping MariaDB mailbox audit test")
	}
	cfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	dbName := cfg.DBName + "_admin_mbaudit"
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

func cleanupAdminMailboxAuditTables(t *testing.T, db *sql.DB) {
	t.Helper()
	for _, tbl := range []string{"audit_events", "admin_sessions", "admin_roles", "user_roles", "role_permissions", "roles", "users", "domains", "orgs"} {
		if _, err := db.Exec("DELETE FROM " + tbl); err != nil {
			t.Errorf("cleanup %s: %v", tbl, err)
		}
	}
	if _, err := db.Exec("UPDATE mailbox_audit_settings SET enabled=1, delegate_read=1, delegate_move=1, delegate_delete=1, delegate_export=1, delegate_send=1, admin_access=1, owner_access=0, owner_read=0, owner_move=0, owner_delete=0, owner_export=0 WHERE id=1"); err != nil {
		t.Errorf("reset mailbox_audit_settings: %v", err)
	}
}

func reqMBJSON(t *testing.T, ts *httptest.Server, method, path, sess, csrf string, body any) (int, string) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, ts.URL+path, rdr)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if sess != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sess})
	}
	if csrf != "" {
		req.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrf})
		req.Header.Set("X-CSRF-Token", csrf)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, rErr := io.ReadAll(resp.Body)
	if cErr := resp.Body.Close(); cErr != nil {
		t.Fatal(cErr)
	}
	if rErr != nil {
		t.Fatal(rErr)
	}
	return resp.StatusCode, string(raw)
}

func TestMailboxAuditAPIUIAndRBAC(t *testing.T) {
	// Source: mailbox audit query/settings parity and RBAC scoping spec.
	db := openAdminMailboxAuditDB(t)
	dir := directory.NewSQL(db)
	if err := dir.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	cleanupAdminMailboxAuditTables(t, db)
	t.Cleanup(func() { cleanupAdminMailboxAuditTables(t, db) })

	domA, err := dir.CreateDomain("mba1.test", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	domB, err := dir.CreateDomain("mba2.test", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sysID := mustCreateAdminUser(t, dir, "sys@mba1.test", "system", 0)
	domBID := mustCreateAdminUser(t, dir, "adminb@mba2.test", "domain", domB)
	if domA <= 0 {
		t.Fatal("domA must be positive")
	}
	srv := NewServer(dir, fakePaths{root: t.TempDir()}, []byte("0123456789abcdef0123456789abcdef"))
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	sysS, sysC := srv.issueSession("sys@mba1.test", sysID)
	domBS, domBC := srv.issueSession("adminb@mba2.test", domBID)
	seedAndAssertMailboxAuditHTTP(t, dir, ts, sysS, sysC, domBS, domBC)
}

func seedAndAssertMailboxAuditHTTP(t *testing.T, dir *directory.SQLDirectory, ts *httptest.Server, sysS, sysC, domBS, domBC string) {
	t.Helper()
	if _, err := directory.RecordMailboxAudit(dir, directory.AuditEvent{
		Source: directory.AuditSourceWebmail, Action: directory.MailboxAuditActionExport,
		Actor: "bob@mba1.test", ActorType: directory.AuditActorDelegate, Target: "shared@mba1.test",
	}, map[string]any{"message_id": "inbox:1", "subject": "Payroll", "format": "eml"}, "shared@mba1.test"); err != nil {
		t.Fatal(err)
	}
	if st, body := reqMBJSON(t, ts, http.MethodGet, "/admin/mailbox-audit", "", "", nil); st != http.StatusUnauthorized {
		t.Fatalf("unauth status=%d want 401 body=%s", st, body)
	}
	if st, body := reqMBJSON(t, ts, http.MethodPut, "/admin/mailbox-audit/settings", domBS, domBC, map[string]any{"enabled": false}); st != http.StatusForbidden {
		t.Fatalf("domain admin settings write status=%d want 403 body=%s", st, body)
	}
	stB, bodyB := reqMBJSON(t, ts, http.MethodGet, "/admin/mailbox-audit?mailbox=shared@mba1.test", domBS, domBC, nil)
	if stB != http.StatusOK || strings.Contains(bodyB, "Payroll") {
		t.Fatalf("cross-domain read leaked data: status=%d body=%s", stB, bodyB)
	}
	stS, bodyS := reqMBJSON(t, ts, http.MethodGet, "/admin/mailbox-audit?mailbox=shared@mba1.test", sysS, sysC, nil)
	if stS != http.StatusOK || !strings.Contains(bodyS, "Payroll") {
		t.Fatalf("system read failed: status=%d body=%s", stS, bodyS)
	}
	assertMailboxAuditCSVAndUI(t, ts, sysS, sysC)
}

func assertMailboxAuditCSVAndUI(t *testing.T, ts *httptest.Server, sysS, sysC string) {
	t.Helper()
	stCSV, bodyCSV := reqMBJSON(t, ts, http.MethodGet, "/admin/mailbox-audit/export?format=csv&mailbox=shared@mba1.test", sysS, sysC, nil)
	if stCSV != http.StatusOK || !strings.Contains(bodyCSV, "Payroll") || !strings.Contains(bodyCSV, "mailbox.export") {
		t.Fatalf("csv export failed: status=%d body=%s", stCSV, bodyCSV)
	}
	stUI, bodyUI := reqMBJSON(t, ts, http.MethodGet, "/admin/ui/mailbox-audit", sysS, sysC, nil)
	if stUI != http.StatusOK || !strings.Contains(bodyUI, "Payroll") {
		t.Fatalf("ui page failed: status=%d body=%s", stUI, bodyUI)
	}
	stSet, bodySet := reqMBJSON(t, ts, http.MethodPut, "/admin/mailbox-audit/settings", sysS, sysC, map[string]any{"owner_access": true, "owner_read": true})
	if stSet != http.StatusOK || !strings.Contains(bodySet, `"owner_access":true`) {
		t.Fatalf("settings update failed: status=%d body=%s", stSet, bodySet)
	}
}
