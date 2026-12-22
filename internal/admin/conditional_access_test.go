package admin

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"testing"

	mysqldriver "github.com/go-sql-driver/mysql"

	"hermex/internal/directory"
)

func openAdminCADB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("HERMEX_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("HERMEX_TEST_MYSQL_DSN not set; skipping MariaDB admin conditional access test")
	}
	cfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	dbName := cfg.DBName + "_admin_ca"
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

func cleanupAdminCATables(t *testing.T, db *sql.DB) {
	t.Helper()
	tables := []string{"conditional_access_policies", "audit_events", "admin_sessions", "admin_roles", "associations", "mlists", "users", "domains", "orgs"}
	for _, tbl := range tables {
		if _, err := db.Exec("DELETE FROM " + tbl); err != nil {
			t.Errorf("cleanup %s: %v", tbl, err)
		}
	}
}

func TestConditionalAccessAPIRBACUIAndEval(t *testing.T) {
	db := openAdminCADB(t)
	dir := directory.NewSQL(db)
	dir.SetKeySecret([]byte("0123456789abcdef0123456789abcdef"))
	if err := dir.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	cleanupAdminCATables(t, db)
	t.Cleanup(func() { cleanupAdminCATables(t, db) })

	domAID, err := dir.CreateDomain("ca1.test", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	domBID, err := dir.CreateDomain("ca2.test", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	orgID, err := dir.CreateOrg("CAOrg", "Org")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dir.AssignDomainToOrg(domAID, orgID); err != nil {
		t.Fatal(err)
	}
	if _, err := dir.CreateUser("alice@ca1.test", "StrongPass!123", t.TempDir()); err != nil {
		t.Fatal(err)
	}
	sysID := mustCreateAdminUser(t, dir, "sys@ca1.test", "system", 0)
	domID := mustCreateAdminUser(t, dir, "dom@ca1.test", "domain", domAID)
	srv := NewServer(dir, fakePaths{root: t.TempDir()}, []byte("0123456789abcdef0123456789abcdef"))
	sysS, sysC := srv.issueSession("sys@ca1.test", sysID)
	domS, domC := srv.issueSession("dom@ca1.test", domID)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	wantStatus(t, authedGET(t, ts, "/admin/conditional-access", "bad"), http.StatusUnauthorized, "unauth list")
	assertCACrossScopeDenied(t, ts, domS, domC, orgID, domBID)
	assertCACreateEvalAndUI(t, ts, sysS, sysC, domS, domC, domAID)
}

func assertCACrossScopeDenied(t *testing.T, ts *httptest.Server, domS, domC string, orgID, domBID int64) {
	t.Helper()
	orgBody := `{"name":"org-bad","scope_type":"org","scope_id":` + strconv.FormatInt(orgID, 10) + `,"enabled":true}`
	wantStatus(t, txDoJSON(t, http.MethodPost, ts.URL+"/admin/conditional-access", domS, domC, orgBody), http.StatusForbidden, "dom admin org policy")
	forBody := `{"name":"dom-bad","scope_type":"domain","scope_id":` + strconv.FormatInt(domBID, 10) + `,"enabled":true}`
	wantStatus(t, txDoJSON(t, http.MethodPost, ts.URL+"/admin/conditional-access", domS, domC, forBody), http.StatusForbidden, "dom admin foreign policy")
}

func assertCACreateEvalAndUI(t *testing.T, ts *httptest.Server, sysS, sysC, domS, domC string, domAID int64) {
	t.Helper()
	ownBody := `{"name":"no-imap-basic","scope_type":"domain","scope_id":` + strconv.FormatInt(domAID, 10) + `,"enabled":true,"block_basic_protocols":["imap"]}`
	raw := wantBody(t, txDoJSON(t, http.MethodPost, ts.URL+"/admin/conditional-access", domS, domC, ownBody), http.StatusCreated, "create domain policy")
	var created directory.ConditionalAccessPolicy
	if err := json.Unmarshal([]byte(raw), &created); err != nil || created.ID == 0 {
		t.Fatalf("decode created policy: err=%v raw=%s", err, raw)
	}
	evalBody := `{"user":"alice@ca1.test","protocol":"imap","auth_method":"password","client_ip":"198.51.100.1"}`
	evalRaw := wantBody(t, txDoJSON(t, http.MethodPost, ts.URL+"/admin/conditional-access/evaluate", domS, domC, evalBody), http.StatusOK, "eval policy")
	wantContains(t, evalRaw, `"basic_auth_blocked"`, "eval deny reason")
	page := wantBody(t, authedGET(t, ts, "/admin/ui/conditional-access", sysS), http.StatusOK, "ui page")
	wantContains(t, page, `/admin/ui/conditional-access/policies`, "ui form")
	wantStatus(t, txDoJSON(t, http.MethodPost, ts.URL+"/admin/conditional-access/"+strconv.FormatInt(created.ID, 10)+"/toggle", sysS, sysC, `{"enabled":false}`), http.StatusOK, "toggle off")
	wantStatus(t, txDoJSON(t, http.MethodDelete, ts.URL+"/admin/conditional-access/"+strconv.FormatInt(created.ID, 10), sysS, sysC, ""), http.StatusNoContent, "delete policy")
}
