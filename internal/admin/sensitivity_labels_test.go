package admin

import (
	"bytes"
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

func openAdminSensitivityDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("HERMEX_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("HERMEX_TEST_MYSQL_DSN not set; skipping MariaDB sensitivity test")
	}
	cfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	dbName := cfg.DBName + "_admin_sens"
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

func TestSensitivityLabelsAPIUIAndRBAC(t *testing.T) {
	// Source: sensitivity admin parity spec requiring unauth 401, domain-admin 403, builtin delete 409, explicit enabled=false honored, and UI 200.
	db := openAdminSensitivityDB(t)
	dir := directory.NewSQL(db)
	if err := dir.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(dir, fakePaths{root: t.TempDir()}, []byte("0123456789abcdef0123456789abcdef"))
	sysCookie, sysCSRF := seedSensitivityAdmin(t, dir, srv)

	if st, body := sensReq(t, srv, http.MethodGet, "/admin/sensitivity-labels/settings", "", "", nil); st != http.StatusUnauthorized {
		t.Fatalf("unauth GET settings = %d: %s", st, body)
	}
	if st, body := sensReq(t, srv, http.MethodGet, "/admin/ui/sensitivity-labels", sysCookie, "", nil); st != http.StatusOK || !strings.Contains(body, "sensitivity-settings-panel") {
		t.Fatalf("UI GET = %d (len=%d)", st, len(body))
	}
	assertSensitivityDomainAdminForbidden(t, dir, srv)
	assertSensitivityCRUDAndDisabledFlag(t, srv, sysCookie, sysCSRF)
}

func assertSensitivityDomainAdminForbidden(t *testing.T, dir *directory.SQLDirectory, srv *Server) {
	t.Helper()
	doms, err := dir.ListDomains()
	if err != nil || len(doms) == 0 {
		t.Fatalf("list domains: %v", err)
	}
	email := "domadmin@sens.test"
	uid, found, err := dir.UserID(email)
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		uid, err = dir.CreateUser(email, "StrongPass!1", t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if err := dir.GrantAdminRole(uid, directory.AdminDomain, doms[0].ID); err != nil {
			t.Fatal(err)
		}
	}
	dCookie, dCSRF := srv.issueSession(email, uid)
	if st, body := sensReq(t, srv, http.MethodPost, "/admin/sensitivity-labels", dCookie, dCSRF, map[string]any{"name": "Nope"}); st != http.StatusForbidden {
		t.Fatalf("domain admin POST = %d, want 403: %s", st, body)
	}
}

func assertSensitivityCRUDAndDisabledFlag(t *testing.T, srv *Server, cookie, csrf string) {
	t.Helper()
	builtinID := assertBuiltinLabelsListed(t, srv, cookie, csrf)
	if dst, dbody := sensReq(t, srv, http.MethodDelete, "/admin/sensitivity-labels/"+strconv.FormatInt(builtinID, 10), cookie, csrf, nil); dst != http.StatusConflict {
		t.Fatalf("delete builtin = %d, want 409: %s", dst, dbody)
	}
	created := assertCreateDisabledCustomLabel(t, srv, cookie, csrf)
	if ust, ubody := sensReq(t, srv, http.MethodPut, "/admin/sensitivity-labels/"+strconv.FormatInt(created.ID, 10), cookie, csrf, map[string]any{"enabled": true}); ust != http.StatusOK || !strings.Contains(ubody, `"enabled":true`) {
		t.Fatalf("update custom = %d: %s", ust, ubody)
	}
	if dst, dbody := sensReq(t, srv, http.MethodDelete, "/admin/sensitivity-labels/"+strconv.FormatInt(created.ID, 10), cookie, csrf, nil); dst != http.StatusOK {
		t.Fatalf("delete custom = %d: %s", dst, dbody)
	}
}

func assertBuiltinLabelsListed(t *testing.T, srv *Server, cookie, csrf string) int64 {
	t.Helper()
	st, listBody := sensReq(t, srv, http.MethodGet, "/admin/sensitivity-labels", cookie, csrf, nil)
	if st != http.StatusOK || !strings.Contains(listBody, directory.BuiltinLabelPublicUUID) {
		t.Fatalf("list labels = %d: %s", st, listBody)
	}
	var listResp struct {
		Labels []directory.SensitivityLabel `json:"labels"`
	}
	if err := json.Unmarshal([]byte(listBody), &listResp); err != nil || len(listResp.Labels) < 4 {
		t.Fatalf("decode labels failed: err=%v body=%s", err, listBody)
	}
	return listResp.Labels[0].ID
}

func assertCreateDisabledCustomLabel(t *testing.T, srv *Server, cookie, csrf string) directory.SensitivityLabel {
	t.Helper()
	cst, cbody := sensReq(t, srv, http.MethodPost, "/admin/sensitivity-labels", cookie, csrf, map[string]any{
		"name":    "Disabled Custom",
		"level":   2,
		"enabled": false,
	})
	if cst != http.StatusCreated {
		t.Fatalf("create custom = %d: %s", cst, cbody)
	}
	var created directory.SensitivityLabel
	if err := json.Unmarshal([]byte(cbody), &created); err != nil {
		t.Fatalf("decode created: %v", err)
	}
	if created.Enabled {
		t.Fatalf("explicit enabled=false was overridden to true: %+v", created)
	}
	return created
}

func seedSensitivityAdmin(t *testing.T, dir *directory.SQLDirectory, srv *Server) (string, string) {
	t.Helper()
	if _, err := dir.CreateDomain("sens.test", t.TempDir()); err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate") {
		t.Fatal(err)
	}
	email := "sys@sens.test"
	uid, found, err := dir.UserID(email)
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		uid, err = dir.CreateUser(email, "StrongPass!1", t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if err := dir.GrantAdminRole(uid, directory.AdminSystem, 0); err != nil {
			t.Fatal(err)
		}
	}
	return srv.issueSession(email, uid)
}

func sensReq(t *testing.T, srv *Server, method, target, cookie, csrf string, payload any) (int, string) {
	t.Helper()
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		body = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, target, body)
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
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	return rr.Code, rr.Body.String()
}
