package admin

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"

	mysqldriver "github.com/go-sql-driver/mysql"

	"hermex/internal/directory"
	"hermex/internal/publicfolder"
)

func openAdminPFMailDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("HERMEX_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("HERMEX_TEST_MYSQL_DSN not set; skipping MariaDB public folder mail test")
	}
	cfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	dbName := cfg.DBName + "_admin_pfmail"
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

func TestPublicFolderMailAdminAPIUIAndCleanup(t *testing.T) {
	// Source: Admin parity spec requiring SystemAdmin REST/UI CRUD, missing-folder 404, require_auth=true default, and cleanup when folder is deleted.
	db := openAdminPFMailDB(t)
	dir := directory.NewSQL(db)
	if err := dir.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	srv := NewServer(dir, fakePaths{root: root}, []byte("0123456789abcdef0123456789abcdef"))
	domName := "pfadm.test"
	if _, err := dir.CreateDomain(domName, root); err != nil {
		t.Fatal(err)
	}
	uid, err := dir.CreateUser("sys@"+domName, "StrongPass!1", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := dir.GrantAdminRole(uid, directory.AdminSystem, 0); err != nil {
		t.Fatal(err)
	}
	fid, err := publicfolder.New(fakePaths{root: root}).CreateFolder(domName, "Helpdesk")
	if err != nil {
		t.Fatal(err)
	}
	cookie, csrf := srv.issueSession("sys@"+domName, uid)
	assertPFMailAdminFlow(t, srv, domName, fid, cookie, csrf)
}

func assertPFMailAdminFlow(t *testing.T, srv *Server, domName string, fid int64, cookie, csrf string) {
	t.Helper()
	fidStr := strconv.FormatInt(fid, 10)
	if st, body := sensReq(t, srv, http.MethodGet, "/admin/public-folders/"+fidStr+"/mail?domain="+domName, "", "", nil); st != http.StatusUnauthorized {
		t.Fatalf("unauth GET = %d: %s", st, body)
	}
	if st, body := sensReq(t, srv, http.MethodPut, "/admin/public-folders/999/mail", cookie, csrf, map[string]any{"domain": domName, "primary_email": "miss@" + domName}); st != http.StatusNotFound {
		t.Fatalf("missing folder PUT = %d, want 404: %s", st, body)
	}
	assertPFMailSaveAndUI(t, srv, domName, fidStr, cookie, csrf)
	assertPFMailDeleteCleanup(t, srv, domName, fidStr, cookie, csrf)
}

func assertPFMailSaveAndUI(t *testing.T, srv *Server, domName, fidStr, cookie, csrf string) {
	t.Helper()
	st, body := sensReq(t, srv, http.MethodPut, "/admin/public-folders/"+fidStr+"/mail", cookie, csrf, map[string]any{
		"domain": domName, "primary_email": "help@" + domName, "aliases": []string{"desk@" + domName}, "send_as_users": []string{"sys@" + domName},
	})
	if st != http.StatusOK {
		t.Fatalf("PUT mail = %d: %s", st, body)
	}
	var cfg directory.PublicFolderMailConfig
	if err := json.Unmarshal([]byte(body), &cfg); err != nil || !cfg.RequireAuth || cfg.CopySentToFolder {
		t.Fatalf("unexpected defaults in saved cfg: err=%v cfg=%+v", err, cfg)
	}
	if ust, ubody := sensReq(t, srv, http.MethodGet, "/admin/ui/public-folders?domain="+domName, cookie, "", nil); ust != http.StatusOK || !strings.Contains(ubody, "help@"+domName) {
		t.Fatalf("UI page missing mail address: st=%d len=%d", ust, len(ubody))
	}
}

func assertPFMailDeleteCleanup(t *testing.T, srv *Server, domName, fidStr, cookie, csrf string) {
	t.Helper()
	if dst, dbody := sensReq(t, srv, http.MethodDelete, "/admin/public-folders/"+fidStr+"?domain="+domName, cookie, csrf, nil); dst != http.StatusOK {
		t.Fatalf("DELETE folder = %d: %s", dst, dbody)
	}
	if gst, gbody := sensReq(t, srv, http.MethodGet, "/admin/public-folders/"+fidStr+"/mail?domain="+domName, cookie, csrf, nil); gst != http.StatusNotFound {
		t.Fatalf("expected mail config cleaned up on folder delete, got %d: %s", gst, gbody)
	}
}
