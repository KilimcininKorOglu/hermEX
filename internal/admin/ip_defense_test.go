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

func openAdminIPDefenseDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("HERMEX_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("HERMEX_TEST_MYSQL_DSN not set; skipping MariaDB ip defense test")
	}
	cfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	dbName := cfg.DBName + "_admin_ipdef"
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

func TestIPDefenseAPIUIAndRBAC(t *testing.T) {
	// Source: approved IP defense spec requiring SystemAdmin write, SystemRead read, loopback ban refusal, allowlist precedence, and dry-run test.
	db := openAdminIPDefenseDB(t)
	dir := directory.NewSQL(db)
	if err := dir.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if err := dir.SetIPDefenseSettings(directory.DefaultIPDefenseSettings()); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(dir, fakePaths{root: t.TempDir()}, []byte("0123456789abcdef0123456789abcdef"))
	sysCookie, sysCSRF := seedIPDefAdmin(t, dir, srv)

	if st, body := ipDefReq(t, srv, http.MethodGet, "/admin/ip-defense/settings", "", "", nil); st != http.StatusUnauthorized {
		t.Fatalf("unauth GET settings = %d: %s", st, body)
	}
	if st, body := ipDefReq(t, srv, http.MethodGet, "/admin/ui/ip-defense", sysCookie, "", nil); st != http.StatusOK || !strings.Contains(body, "ip-defense-settings-panel") {
		t.Fatalf("UI GET = %d (len=%d)", st, len(body))
	}
	assertIPDefDomainAdminForbidden(t, dir, srv)
	assertIPDefBanAllowDryRun(t, srv, sysCookie, sysCSRF)
}

func assertIPDefDomainAdminForbidden(t *testing.T, dir *directory.SQLDirectory, srv *Server) {
	t.Helper()
	doms, err := dir.ListDomains()
	if err != nil || len(doms) == 0 {
		t.Fatalf("list domains: %v", err)
	}
	domID := doms[0].ID
	email := "domadmin@ipdef.test"
	uid, found, err := dir.UserID(email)
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		uid, err = dir.CreateUser(email, "StrongPass!1", t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if err := dir.GrantAdminRole(uid, directory.AdminDomain, domID); err != nil {
			t.Fatal(err)
		}
	}
	dCookie, dCSRF := srv.issueSession(email, uid)
	if st, body := ipDefReq(t, srv, http.MethodPost, "/admin/ip-defense/bans", dCookie, dCSRF, map[string]any{"target": "203.0.113.88"}); st != http.StatusForbidden {
		t.Fatalf("domain admin POST ban = %d, want 403: %s", st, body)
	}
}

func seedIPDefAdmin(t *testing.T, dir *directory.SQLDirectory, srv *Server) (string, string) {
	t.Helper()
	domID, err := dir.CreateDomain("ipdef.test", t.TempDir())
	if err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate") {
		t.Fatal(err)
	}
	if domID == 0 {
		doms, lErr := dir.ListDomains()
		if lErr != nil || len(doms) == 0 {
			t.Fatalf("find domain: %v", lErr)
		}
	}
	email := "sys@ipdef.test"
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

func assertIPDefBanAllowDryRun(t *testing.T, srv *Server, cookie, csrf string) {
	t.Helper()
	banID := mustCreateAndVerifyIPDefBan(t, srv, cookie, csrf)
	allowID := mustCreateAndVerifyIPDefAllow(t, srv, cookie, csrf)
	if st, body := ipDefReq(t, srv, http.MethodDelete, "/admin/ip-defense/allowlist/"+strconv.FormatInt(allowID, 10), cookie, csrf, nil); st != http.StatusOK {
		t.Fatalf("DELETE allow = %d: %s", st, body)
	}
	if st, body := ipDefReq(t, srv, http.MethodDelete, "/admin/ip-defense/bans/"+strconv.FormatInt(banID, 10), cookie, csrf, nil); st != http.StatusOK {
		t.Fatalf("DELETE ban = %d: %s", st, body)
	}
}

func mustCreateAndVerifyIPDefBan(t *testing.T, srv *Server, cookie, csrf string) int64 {
	t.Helper()
	if st, body := ipDefReq(t, srv, http.MethodPost, "/admin/ip-defense/bans", cookie, csrf, map[string]any{"target": "127.0.0.1"}); st != http.StatusBadRequest {
		t.Fatalf("loopback ban = %d, want 400: %s", st, body)
	}
	banRec := ipDefReqRec(t, srv, http.MethodPost, "/admin/ip-defense/bans", cookie, csrf, map[string]any{"target": "203.0.113.0/24", "ttl_seconds": 300, "reason": "test"})
	st, body := banRec.Code, banRec.Body.String()
	if st != http.StatusCreated {
		t.Fatalf("POST ban = %d: %s", st, body)
	}
	banResp := banRec.Result()
	if err := banResp.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if ct := banResp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("POST ban Content-Type = %q, want application/json", ct)
	}
	var ban directory.IPDefenseBan
	if err := json.Unmarshal([]byte(body), &ban); err != nil || ban.ID <= 0 {
		t.Fatalf("decode ban: err=%v body=%s", err, body)
	}
	st, body = ipDefReq(t, srv, http.MethodPost, "/admin/ip-defense/test", cookie, csrf, map[string]any{"ip": "203.0.113.77"})
	if st != http.StatusOK || !strings.Contains(body, `"blocked":true`) {
		t.Fatalf("dry-run banned = %d: %s", st, body)
	}
	return ban.ID
}

func mustCreateAndVerifyIPDefAllow(t *testing.T, srv *Server, cookie, csrf string) int64 {
	t.Helper()
	allowRec := ipDefReqRec(t, srv, http.MethodPost, "/admin/ip-defense/allowlist", cookie, csrf, map[string]any{"target": "203.0.113.77", "note": "override"})
	st, body := allowRec.Code, allowRec.Body.String()
	if st != http.StatusCreated {
		t.Fatalf("POST allowlist = %d: %s", st, body)
	}
	allowResp := allowRec.Result()
	if err := allowResp.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if ct := allowResp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("POST allowlist Content-Type = %q, want application/json", ct)
	}
	var allow directory.IPDefenseAllowEntry
	if err := json.Unmarshal([]byte(body), &allow); err != nil || allow.ID <= 0 {
		t.Fatalf("decode allow: err=%v body=%s", err, body)
	}
	st, body = ipDefReq(t, srv, http.MethodPost, "/admin/ip-defense/test", cookie, csrf, map[string]any{"ip": "203.0.113.77"})
	if st != http.StatusOK || !strings.Contains(body, `"exempt":true`) {
		t.Fatalf("dry-run allow override = %d: %s", st, body)
	}
	return allow.ID
}

func ipDefReq(t *testing.T, srv *Server, method, path, cookie, csrf string, payload any) (int, string) {
	t.Helper()
	rec := ipDefReqRec(t, srv, method, path, cookie, csrf, payload)
	return rec.Code, rec.Body.String()
}

func ipDefReqRec(t *testing.T, srv *Server, method, path, cookie, csrf string, payload any) *httptest.ResponseRecorder {
	t.Helper()
	var body io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		body = bytes.NewReader(b)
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
	return rec
}
