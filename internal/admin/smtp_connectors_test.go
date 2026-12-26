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

func openAdminConnectorDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("HERMEX_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("HERMEX_TEST_MYSQL_DSN not set; skipping MariaDB admin connector test")
	}
	cfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	dbName := cfg.DBName + "_admin_conn"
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

func setupConnectorAdminEnv(t *testing.T) (ts *httptest.Server, sysS, sysC, daS, daC string) {
	t.Helper()
	db := openAdminConnectorDB(t)
	dir := directory.NewSQL(db)
	if err := dir.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	for _, tbl := range []string{"smtp_connector_usage", "smtp_connectors", "audit_events", "admin_sessions", "admin_roles", "users", "domains", "orgs"} {
		if _, err := db.Exec("DELETE FROM " + tbl); err != nil {
			t.Fatalf("cleanup %s: %v", tbl, err)
		}
	}
	root := t.TempDir()
	domA, err := dir.CreateDomain("alpha.test", filepath.Join(root, "alpha"))
	if err != nil {
		t.Fatalf("CreateDomain: %v", err)
	}
	sysID, err := dir.CreateUser("sys@alpha.test", "StrongPass!1", filepath.Join(root, "sys"))
	if err != nil {
		t.Fatalf("CreateUser sys: %v", err)
	}
	daID, err := dir.CreateUser("da@alpha.test", "StrongPass!1", filepath.Join(root, "da"))
	if err != nil {
		t.Fatalf("CreateUser da: %v", err)
	}
	if err := dir.GrantAdminRole(sysID, directory.AdminSystem, 0); err != nil {
		t.Fatalf("GrantAdminRole sys: %v", err)
	}
	if err := dir.GrantAdminRole(daID, directory.AdminDomain, domA); err != nil {
		t.Fatalf("GrantAdminRole da: %v", err)
	}
	srv := NewServer(dir, fakePaths{root: root}, []byte("conn-admin-secret"))
	ts = httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	sysS, sysC = loginAs(t, ts, "sys@alpha.test", "StrongPass!1")
	daS, daC = loginAs(t, ts, "da@alpha.test", "StrongPass!1")
	return ts, sysS, sysC, daS, daC
}

func TestAdminSMTPConnectorsRBACAndCRUD(t *testing.T) {
	ts, sysS, sysC, daS, daC := setupConnectorAdminEnv(t)
	wantStatus(t, apiReqWithSession(t, ts, http.MethodGet, "/admin/smtp-connectors", "", "", ""), http.StatusUnauthorized, "unauth list")
	wantStatus(t, apiReqWithSession(t, ts, http.MethodGet, "/admin/smtp-connectors", daS, daC, ""), http.StatusForbidden, "dom admin list forbidden")
	wantStatus(t, apiReqWithSession(t, ts, http.MethodPost, "/admin/smtp-connectors", daS, daC, `{}`), http.StatusForbidden, "dom admin create forbidden")

	empty := wantBody(t, apiReqWithSession(t, ts, http.MethodGet, "/admin/smtp-connectors", sysS, sysC, ""), http.StatusOK, "empty list")
	if !strings.Contains(empty, `"connectors":[]`) {
		t.Fatalf("empty connectors JSON = %s", empty)
	}
	wantStatus(t, apiReqWithSession(t, ts, http.MethodPost, "/admin/smtp-connectors", sysS, sysC, `{"name":"nocidr","connector_type":"direct_send","enabled":true}`), http.StatusBadRequest, "anon direct_send without cidr")

	body := wantBody(t, apiReqWithSession(t, ts, http.MethodPost, "/admin/smtp-connectors", sysS, sysC, `{"name":"mfp","connector_type":"direct_send","enabled":true,"priority":10,"source_cidrs":["192.0.2.10"],"allowed_senders":["@alpha.test"],"require_tls":true}`), http.StatusCreated, "create valid direct_send")
	var created directory.SMTPConnector
	if err := json.Unmarshal([]byte(body), &created); err != nil || created.ID <= 0 {
		t.Fatalf("decode created: %v body=%s", err, body)
	}
	idStr := strconv.FormatInt(created.ID, 10)
	wantStatus(t, apiReqWithSession(t, ts, http.MethodGet, "/admin/smtp-connectors/"+idStr, sysS, sysC, ""), http.StatusOK, "get connector")
	wantStatus(t, apiReqWithSession(t, ts, http.MethodPut, "/admin/smtp-connectors/"+idStr, sysS, sysC, `{"name":"mfp","connector_type":"direct_send","enabled":false,"priority":15,"source_cidrs":["192.0.2.10"],"allowed_senders":["@alpha.test"],"require_tls":true}`), http.StatusOK, "update connector")
	wantStatus(t, apiReqWithSession(t, ts, http.MethodDelete, "/admin/smtp-connectors/"+idStr, sysS, sysC, ""), http.StatusNoContent, "delete connector")
}
