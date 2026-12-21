package admin

import (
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

func openAdminABPHABTestDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("HERMEX_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("HERMEX_TEST_MYSQL_DSN not set; skipping MariaDB admin ABP/HAB test")
	}
	cfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	dbName := cfg.DBName + "_admin_abphab"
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

type adminABPHABEnv struct {
	h      http.Handler
	dom1   int64
	dom2   int64
	sysTok string
	domTok string
}

func setupAdminABPHABEnv(t *testing.T) adminABPHABEnv {
	t.Helper()
	db := openAdminABPHABTestDB(t)
	dir := directory.NewSQL(db)
	dir.SetKeySecret([]byte("0123456789abcdef0123456789abcdef"))
	if err := dir.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupAdminABPHABTables(t, db) })

	dom1, err := dir.CreateDomain("alpha.test", "/tmp/alpha")
	if err != nil {
		t.Fatal(err)
	}
	dom2, err := dir.CreateDomain("beta.test", "/tmp/beta")
	if err != nil {
		t.Fatal(err)
	}
	sysID := mustCreateAdminUser(t, dir, "sys@alpha.test", "system", 0)
	domID := mustCreateAdminUser(t, dir, "adm@alpha.test", "domain", dom1)
	if _, err := dir.CreateUser("bob@beta.test", "StrongPass!123", "/tmp/beta/bob"); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(dir, fakePaths{root: t.TempDir()}, []byte("0123456789abcdef0123456789abcdef"))
	exp := time.Now().Add(time.Hour).Unix()
	return adminABPHABEnv{
		h:      srv.Handler(),
		dom1:   dom1,
		dom2:   dom2,
		sysTok: signToken(srv.secret, claims{Login: "sys@alpha.test", UserID: sysID, Expiry: exp}),
		domTok: signToken(srv.secret, claims{Login: "adm@alpha.test", UserID: domID, Expiry: exp}),
	}
}

func cleanupAdminABPHABTables(t *testing.T, db *sql.DB) {
	t.Helper()
	for _, q := range []string{
		`DELETE FROM user_org_hierarchy`,
		`DELETE FROM hab_members`,
		`DELETE FROM hab_groups`,
		`DELETE FROM abp_user_assignments`,
		`DELETE FROM abp_domain_defaults`,
		`DELETE FROM address_book_policies`,
		`DELETE FROM admin_roles`,
		`DELETE FROM users`,
		`DELETE FROM domains`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Errorf("cleanup %s: %v", q, err)
		}
	}
}

func TestAdminABPHABRESTRBACAndUI(t *testing.T) {
	env := setupAdminABPHABEnv(t)
	crossBody := `{"name":"Beta ABP","scope_type":"domain","scope_id":` + strconv.FormatInt(env.dom2, 10) + `,"enabled":true}`
	if rec := doBearerReq(env.h, http.MethodPost, "/admin/abp", env.domTok, crossBody); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-domain ABP create returned %d, want 403", rec.Code)
	}
	ownBody := `{"name":"Alpha ABP","scope_type":"domain","scope_id":` + strconv.FormatInt(env.dom1, 10) + `,"enabled":true,"gal_departments":["Eng"]}`
	rec := doBearerReq(env.h, http.MethodPost, "/admin/abp", env.domTok, ownBody)
	if rec.Code != http.StatusCreated {
		t.Fatalf("own ABP create returned %d: %s", rec.Code, rec.Body.String())
	}
	var pol directory.AddressBookPolicy
	if err := json.Unmarshal(rec.Body.Bytes(), &pol); err != nil {
		t.Fatal(err)
	}
	assertCrossTenantABPAssignmentDenied(t, env, pol.ID)
	assertAdminABPHABUIAndCSRF(t, env)
}

func assertCrossTenantABPAssignmentDenied(t *testing.T, env adminABPHABEnv, abpID int64) {
	t.Helper()
	assignCross := `{"username":"bob@beta.test","abp_id":` + strconv.FormatInt(abpID, 10) + `}`
	if rec := doBearerReq(env.h, http.MethodPost, "/admin/abp/user-assignments", env.domTok, assignCross); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant user ABP assign returned %d, want 403", rec.Code)
	}
	defCross := `{"domain_id":` + strconv.FormatInt(env.dom2, 10) + `,"abp_id":` + strconv.FormatInt(abpID, 10) + `}`
	if rec := doBearerReq(env.h, http.MethodPost, "/admin/abp/domain-defaults", env.domTok, defCross); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant domain default returned %d, want 403", rec.Code)
	}
}

func assertAdminABPHABUIAndCSRF(t *testing.T, env adminABPHABEnv) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/admin/ui/abp-hab", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: env.sysTok})
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Address Book Policies") {
		t.Fatalf("UI page failed: %d", rec.Code)
	}
	form := url.Values{"name": {"NoCSRF"}, "scope_type": {"domain"}, "scope_id": {strconv.FormatInt(env.dom1, 10)}}
	req = httptest.NewRequest(http.MethodPost, "/admin/ui/abp", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: env.sysTok})
	rec = httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("UI POST without CSRF returned %d, want 403", rec.Code)
	}
}
