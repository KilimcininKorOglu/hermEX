package admin

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"

	"hermex/internal/directory"
)

func openAdminFedTestDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("HERMEX_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("HERMEX_TEST_MYSQL_DSN not set; skipping MariaDB admin federation test")
	}
	cfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	dbName := cfg.DBName + "_admin_fed"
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
		if err := db.Close(); err != nil {
			t.Errorf("close db: %v", err)
		}
	})
	return db
}

type adminFedEnv struct {
	h      http.Handler
	sysTok string
	domTok string
}

func setupAdminFedEnv(t *testing.T) adminFedEnv {
	t.Helper()
	db := openAdminFedTestDB(t)
	dir := directory.NewSQL(db)
	dir.SetKeySecret([]byte("0123456789abcdef0123456789abcdef"))
	if err := dir.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupAdminFedTables(t, db) })

	dom1, err := dir.CreateDomain("alpha.test", "/tmp/alpha")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dir.CreateDomain("beta.test", "/tmp/beta"); err != nil {
		t.Fatal(err)
	}
	sysID := mustCreateAdminUser(t, dir, "sys@alpha.test", "system", 0)
	domID := mustCreateAdminUser(t, dir, "adm@alpha.test", "domain", dom1)
	srv := NewServer(dir, fakePaths{root: t.TempDir()}, []byte("0123456789abcdef0123456789abcdef"))
	exp := time.Now().Add(time.Hour).Unix()
	return adminFedEnv{
		h:      srv.Handler(),
		sysTok: signToken(srv.secret, claims{Login: "sys@alpha.test", UserID: sysID, Expiry: exp}),
		domTok: signToken(srv.secret, claims{Login: "adm@alpha.test", UserID: domID, Expiry: exp}),
	}
}

func mustCreateAdminUser(t *testing.T, dir *directory.SQLDirectory, email, role string, scope int64) int64 {
	t.Helper()
	id, err := dir.CreateUser(email, "StrongPass!123", "/tmp/"+role)
	if err != nil {
		t.Fatal(err)
	}
	if err := dir.GrantAdminRole(id, role, scope); err != nil {
		t.Fatal(err)
	}
	return id
}

func cleanupAdminFedTables(t *testing.T, db *sql.DB) {
	t.Helper()
	for _, q := range []string{
		`DELETE FROM freebusy_federation_logs`,
		`DELETE FROM freebusy_federation_relationships`,
		`DELETE FROM freebusy_federation_settings`,
		`DELETE FROM admin_roles`,
		`DELETE FROM users`,
		`DELETE FROM domains`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Errorf("cleanup %s: %v", q, err)
		}
	}
}

func doBearerReq(h http.Handler, method, target, tok, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(csrfHeader, "csrf-tok")
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
	req.AddCookie(&http.Cookie{Name: csrfCookie, Value: "csrf-tok"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestAdminFederationRESTRBACAndUI(t *testing.T) {
	env := setupAdminFedEnv(t)
	settingsBody := `{"enabled":true,"token_ttl_seconds":120,"clock_skew_seconds":60,"max_window_days":42}`
	if rec := doBearerReq(env.h, http.MethodPut, "/admin/federation/settings", env.domTok, settingsBody); rec.Code != http.StatusForbidden {
		t.Fatalf("domain admin PUT settings returned %d, want 403", rec.Code)
	}
	if rec := doBearerReq(env.h, http.MethodPut, "/admin/federation/settings", env.sysTok, settingsBody); rec.Code != http.StatusOK {
		t.Fatalf("sysadmin PUT settings returned %d: %s", rec.Code, rec.Body.String())
	}
	assertAdminFedRelLifecycle(t, env)
	assertAdminFedUICSRF(t, env)
}

func assertAdminFedRelLifecycle(t *testing.T, env adminFedEnv) {
	t.Helper()
	otherBody := `{"name":"Forbidden","source_domain":"beta.test","partner_domain":"alpha.test","enabled":true,"target_type":"local","auth_mode":"hmac","outbound_detail":"availability_only","inbound_detail":"availability_only"}`
	if rec := doBearerReq(env.h, http.MethodPost, "/admin/federation/relationships", env.domTok, otherBody); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-domain create returned %d, want 403", rec.Code)
	}
	ownBody := `{"name":"Own","source_domain":"alpha.test","partner_domain":"beta.test","enabled":true,"target_type":"local","auth_mode":"hmac","outbound_detail":"availability_only","inbound_detail":"availability_only","shared_secret":"top-secret-xyz"}`
	rec := doBearerReq(env.h, http.MethodPost, "/admin/federation/relationships", env.domTok, ownBody)
	if rec.Code != http.StatusCreated || strings.Contains(rec.Body.String(), "top-secret-xyz") {
		t.Fatalf("own create failed or leaked secret: %d %s", rec.Code, rec.Body.String())
	}
	var created directory.FederationRelationship
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	rot := doBearerReq(env.h, http.MethodPost, "/admin/federation/relationships/"+strconv.FormatInt(created.ID, 10)+"/rotate-secret", env.domTok, "")
	if rot.Code != http.StatusOK || !strings.Contains(rot.Body.String(), "shared_secret") {
		t.Fatalf("rotate-secret failed: %d %s", rot.Code, rot.Body.String())
	}
}

func assertAdminFedUICSRF(t *testing.T, env adminFedEnv) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/admin/ui/federation", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: env.sysTok})
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Free/Busy Federation") {
		t.Fatalf("UI page failed: %d", rec.Code)
	}
	form := url.Values{"enabled": {"1"}, "token_ttl_seconds": {"120"}, "clock_skew_seconds": {"60"}, "max_window_days": {"42"}}
	req = httptest.NewRequest(http.MethodPost, "/admin/ui/federation/settings", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: env.sysTok})
	rec = httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("UI POST without CSRF returned %d, want 403", rec.Code)
	}
}
