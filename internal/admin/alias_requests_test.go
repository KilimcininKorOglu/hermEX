package admin

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	mysqldriver "github.com/go-sql-driver/mysql"

	"hermex/internal/directory"
)

func openAdminAliasReqDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("HERMEX_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("HERMEX_TEST_MYSQL_DSN not set; skipping MariaDB admin alias request test")
	}
	cfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	dbName := cfg.DBName + "_admin_aliasreq"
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

type aliasReqAdminFixture struct {
	dir     *directory.SQLDirectory
	ts      *httptest.Server
	domAID  int64
	domBID  int64
	sysSess string
	sysCSRF string
	daSess  string
	daCSRF  string
}

func seedAliasReqUsersAndRoles(t *testing.T, dir *directory.SQLDirectory, root string, domA int64) {
	t.Helper()
	sysID, err := dir.CreateUser("sys@alpha.test", "StrongPass!1", filepath.Join(root, "sys"))
	if err != nil {
		t.Fatalf("CreateUser sys: %v", err)
	}
	daID, err := dir.CreateUser("da@alpha.test", "StrongPass!1", filepath.Join(root, "da"))
	if err != nil {
		t.Fatalf("CreateUser da: %v", err)
	}
	if _, err := dir.CreateUser("alice@alpha.test", "StrongPass!1", filepath.Join(root, "alice")); err != nil {
		t.Fatalf("CreateUser alice: %v", err)
	}
	if _, err := dir.CreateUser("bob@beta.test", "StrongPass!1", filepath.Join(root, "bob")); err != nil {
		t.Fatalf("CreateUser bob: %v", err)
	}
	if err := dir.GrantAdminRole(sysID, directory.AdminSystem, 0); err != nil {
		t.Fatalf("GrantAdminRole sys: %v", err)
	}
	if err := dir.GrantAdminRole(daID, directory.AdminDomain, domA); err != nil {
		t.Fatalf("GrantAdminRole da: %v", err)
	}
}

func setupAliasReqAdminFixture(t *testing.T) aliasReqAdminFixture {
	t.Helper()
	db := openAdminAliasReqDB(t)
	dir := directory.NewSQL(db)
	if err := dir.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	for _, tbl := range []string{"admin_approval_requests", "aliases", "alias_request_settings", "audit_events", "admin_sessions", "admin_roles", "users", "domains", "orgs"} {
		if _, err := db.Exec("DELETE FROM " + tbl); err != nil {
			t.Fatalf("cleanup %s: %v", tbl, err)
		}
	}
	root := t.TempDir()
	domA, err := dir.CreateDomain("alpha.test", filepath.Join(root, "alpha"))
	if err != nil {
		t.Fatalf("CreateDomain alpha: %v", err)
	}
	domB, err := dir.CreateDomain("beta.test", filepath.Join(root, "beta"))
	if err != nil {
		t.Fatalf("CreateDomain beta: %v", err)
	}
	seedAliasReqUsersAndRoles(t, dir, root, domA)
	srv := NewServer(dir, fakePaths{root: root}, []byte("alias-req-secret"))
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	sysS, sysC := loginAs(t, ts, "sys@alpha.test", "StrongPass!1")
	daS, daC := loginAs(t, ts, "da@alpha.test", "StrongPass!1")
	return aliasReqAdminFixture{dir: dir, ts: ts, domAID: domA, domBID: domB, sysSess: sysS, sysCSRF: sysC, daSess: daS, daCSRF: daC}
}

func loginAs(t *testing.T, ts *httptest.Server, user, pass string) (string, string) {
	t.Helper()
	body, err := json.Marshal(map[string]string{"login": user, "password": pass})
	if err != nil {
		t.Fatalf("marshal login: %v", err)
	}
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/admin/login", strings.NewReader(string(body)))
	if err != nil {
		t.Fatalf("new login req: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("login %s: %v", user, err)
	}
	if cErr := resp.Body.Close(); cErr != nil {
		t.Errorf("close login body: %v", cErr)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login %s status = %d", user, resp.StatusCode)
	}
	var sess, csrf string
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookie {
			sess = c.Value
		}
		if c.Name == csrfCookie {
			csrf = c.Value
		}
	}
	return sess, csrf
}

func TestAdminAliasRequestRBACAndApprovalFlow(t *testing.T) {
	fx := setupAliasReqAdminFixture(t)
	wantStatus(t, apiReqWithSession(t, fx.ts, http.MethodPut, "/admin/alias-requests/settings", fx.daSess, fx.daCSRF, `{"enabled":true}`), http.StatusForbidden, "dom admin cannot edit global settings")
	wantStatus(t, apiReqWithSession(t, fx.ts, http.MethodPut, "/admin/alias-requests/settings", fx.sysSess, fx.sysCSRF, `{"enabled":true,"max_pending_per_user":0}`), http.StatusBadRequest, "invalid max pending")
	wantStatus(t, apiReqWithSession(t, fx.ts, http.MethodPut, "/admin/alias-requests/settings", fx.sysSess, fx.sysCSRF, `{"enabled":true,"allow_temporary":true,"max_pending_per_user":5,"max_temporary_days":30,"request_ttl_hours":24}`), http.StatusOK, "sys admin enables alias requests")

	reqA, err := fx.dir.SubmitAliasRequest("alice@alpha.test", "press@alpha.test", "Press inbox", 14)
	if err != nil {
		t.Fatalf("SubmitAliasRequest A: %v", err)
	}
	reqSelf, err := fx.dir.SubmitAliasRequest("da@alpha.test", "daself@alpha.test", "Self request", 0)
	if err != nil {
		t.Fatalf("SubmitAliasRequest self: %v", err)
	}
	reqB, err := fx.dir.SubmitAliasRequest("bob@beta.test", "press@beta.test", "Other domain", 0)
	if err != nil {
		t.Fatalf("SubmitAliasRequest B: %v", err)
	}

	wantStatus(t, apiReqWithSession(t, fx.ts, http.MethodPost, "/admin/approvals/"+strconv.FormatInt(reqB.ID, 10)+"/approve", fx.daSess, fx.daCSRF, `{}`), http.StatusForbidden, "cross-domain approve blocked")
	wantStatus(t, apiReqWithSession(t, fx.ts, http.MethodPost, "/admin/approvals/"+strconv.FormatInt(reqSelf.ID, 10)+"/approve", fx.daSess, fx.daCSRF, `{}`), http.StatusForbidden, "self approve blocked")
	wantStatus(t, apiReqWithSession(t, fx.ts, http.MethodPost, "/admin/approvals/"+strconv.FormatInt(reqA.ID, 10)+"/approve", fx.daSess, fx.daCSRF, `{"note":"approved"}`), http.StatusOK, "domain admin approves own domain")

	aliases, err := fx.dir.ListAliasDetailsFor("alice@alpha.test")
	if err != nil || len(aliases) != 1 || aliases[0].Alias != "press@alpha.test" || aliases[0].ExpiresAt == 0 {
		t.Fatalf("ListAliasDetailsFor alice = (%+v, %v)", aliases, err)
	}
	sweepBody := wantBody(t, apiReqWithSession(t, fx.ts, http.MethodPost, "/admin/alias-requests/sweep", fx.sysSess, fx.sysCSRF, `{}`), http.StatusOK, "sweep endpoint")
	if !strings.Contains(sweepBody, `"removed":0`) {
		t.Fatalf("sweepBody = %s, want removed:0", sweepBody)
	}
}
