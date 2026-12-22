package admin

import (
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"

	mysqldriver "github.com/go-sql-driver/mysql"

	"hermex/internal/directory"
)

func openAdminTxDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("HERMEX_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("HERMEX_TEST_MYSQL_DSN not set; skipping MariaDB admin transactional test")
	}
	cfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	dbName := cfg.DBName + "_admin_tx"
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

func cleanupAdminTxTables(t *testing.T, db *sql.DB) {
	t.Helper()
	tables := []string{"transactional_idempotency", "transactional_key_usage", "transactional_api_keys", "audit_events", "admin_sessions", "admin_roles", "users", "domains", "orgs"}
	for _, tbl := range tables {
		if _, err := db.Exec("DELETE FROM " + tbl); err != nil {
			t.Errorf("cleanup %s: %v", tbl, err)
		}
	}
}

func txDoJSON(t *testing.T, method, url, sessTok, csrfTok, body string) *http.Response {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(&http.Cookie{Name: "hermex_admin", Value: sessTok})
	if csrfTok != "" {
		req.AddCookie(&http.Cookie{Name: "hermex_admin_csrf", Value: csrfTok})
		req.Header.Set("X-CSRF-Token", csrfTok)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestTransactionalKeyAPIRBACAndUI(t *testing.T) {
	db := openAdminTxDB(t)
	dir := directory.NewSQL(db)
	dir.SetKeySecret([]byte("0123456789abcdef0123456789abcdef"))
	if err := dir.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	cleanupAdminTxTables(t, db)
	t.Cleanup(func() { cleanupAdminTxTables(t, db) })

	domAID, err := dir.CreateDomain("txa.test", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	domBID, err := dir.CreateDomain("txb.test", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	orgID, err := dir.CreateOrg("TxOrg", "Org")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dir.AssignDomainToOrg(domAID, orgID); err != nil {
		t.Fatal(err)
	}
	sysID := mustCreateAdminUser(t, dir, "sys@txa.test", "system", 0)
	domID := mustCreateAdminUser(t, dir, "dom@txa.test", "domain", domAID)
	srv := NewServer(dir, fakePaths{root: t.TempDir()}, []byte("0123456789abcdef0123456789abcdef"))
	sysS, sysC := srv.issueSession("sys@txa.test", sysID)
	domS, domC := srv.issueSession("dom@txa.test", domID)

	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	wantStatus(t, authedGET(t, ts, "/admin/transactional-keys", "bad"), http.StatusUnauthorized, "unauth GET keys")
	assertTxKeyCrossScopeDenied(t, ts, domS, domC, orgID, domBID)
	keyID := createAndVerifyOwnDomainTxKey(t, ts, domS, domC, domAID)
	assertTxKeySysAdminAndUI(t, ts, sysS, sysC, domS, domC, keyID)
}

func assertTxKeyCrossScopeDenied(t *testing.T, ts *httptest.Server, domS, domC string, orgID, domBID int64) {
	t.Helper()
	orgBody := `{"name":"org-bad","scope_type":"org","scope_id":` + strconv.FormatInt(orgID, 10) + `,"hourly_quota":10}`
	wantStatus(t, txDoJSON(t, http.MethodPost, ts.URL+"/admin/transactional-keys", domS, domC, orgBody), http.StatusForbidden, "domain admin org create")
	otherBody := `{"name":"dom-bad","scope_type":"domain","scope_id":` + strconv.FormatInt(domBID, 10) + `,"hourly_quota":10}`
	wantStatus(t, txDoJSON(t, http.MethodPost, ts.URL+"/admin/transactional-keys", domS, domC, otherBody), http.StatusForbidden, "domain admin foreign create")
}

func createAndVerifyOwnDomainTxKey(t *testing.T, ts *httptest.Server, domS, domC string, domAID int64) int64 {
	t.Helper()
	ownBody := `{"name":"ci-own","scope_type":"domain","scope_id":` + strconv.FormatInt(domAID, 10) + `,"allowed_senders":["noreply@txa.test"],"hourly_quota":25,"default_priority":3}`
	raw := wantBody(t, txDoJSON(t, http.MethodPost, ts.URL+"/admin/transactional-keys", domS, domC, ownBody), http.StatusCreated, "domain admin own create")
	var created struct {
		Key  string                         `json:"key"`
		Info directory.TransactionalKeyInfo `json:"info"`
	}
	if err := json.Unmarshal([]byte(raw), &created); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(created.Key, directory.TransactionalKeyPrefix) {
		t.Fatalf("missing key prefix: %q", created.Key)
	}
	return created.Info.ID
}

func assertTxKeySysAdminAndUI(t *testing.T, ts *httptest.Server, sysS, sysC, domS, domC string, keyID int64) {
	t.Helper()
	usage := wantBody(t, authedGET(t, ts, "/admin/transactional-keys/"+strconv.FormatInt(keyID, 10)+"/usage?hours=12", domS), http.StatusOK, "usage read")
	wantContains(t, usage, `"hourly_quota":25`, "hourly quota in usage")
	wantStatus(t, txDoJSON(t, http.MethodPost, ts.URL+"/admin/transactional-keys/prune", domS, domC, `{}`), http.StatusForbidden, "domain admin prune")
	wantStatus(t, txDoJSON(t, http.MethodPost, ts.URL+"/admin/transactional-keys/prune", sysS, sysC, `{}`), http.StatusOK, "sys admin prune")
	page := wantBody(t, authedGET(t, ts, "/admin/ui/transactional", sysS), http.StatusOK, "ui transactional page")
	wantContains(t, page, `/admin/ui/transactional/keys`, "ui create form action")
}
