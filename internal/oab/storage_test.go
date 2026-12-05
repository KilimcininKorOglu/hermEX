package oab

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"

	mysqldriver "github.com/go-sql-driver/mysql"

	"hermex/internal/directory"
)

func openOABMariaDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("HERMEX_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("HERMEX_TEST_MYSQL_DSN not set; skipping MariaDB OAB test")
	}
	cfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatalf("parse DSN: %v", err)
	}
	cfg.DBName += "_oab"
	bootCfg := *cfg
	bootCfg.DBName = ""
	boot, err := sql.Open("mysql", bootCfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	if res, eErr := boot.Exec("CREATE DATABASE IF NOT EXISTS `" + cfg.DBName + "` CHARACTER SET utf8mb4"); eErr != nil || res == nil {
		t.Fatalf("create db: err=%v res=%v", eErr, res)
	}
	if cErr := boot.Close(); cErr != nil {
		t.Fatal(cErr)
	}
	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeOABTestDB(t, db) })
	return db
}

func closeOABTestDB(t *testing.T, db *sql.DB) {
	t.Helper()
	if err := db.Close(); err != nil {
		t.Errorf("close db: %v", err)
	}
}

func openOABMariaDBTestDir(t *testing.T) *directory.SQLDirectory {
	t.Helper()
	db := openOABMariaDB(t)
	dir := directory.NewSQL(db)
	if err := dir.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	stmts := []string{
		`DELETE FROM oab_files`, `DELETE FROM oab_oals`, `DELETE FROM oab_tenants`,
		`DELETE FROM users`, `DELETE FROM domains`, `DELETE FROM orgs`,
	}
	for idx := range stmts {
		if res, eErr := db.Exec(stmts[idx]); eErr != nil || res == nil {
			t.Fatalf("%s: err=%v res=%v", stmts[idx], eErr, res)
		}
	}
	return dir
}

func TestMultiNodeMariaDBOABSharing(t *testing.T) {
	dir := openOABMariaDBTestDir(t)
	domID, err := dir.CreateDomain("oabcluster.test", t.TempDir())
	if err != nil || domID <= 0 {
		t.Fatalf("CreateDomain: id=%d err=%v", domID, err)
	}
	if uid, err := dir.CreateUser("alice@oabcluster.test", "StrongPass!1", t.TempDir()); err != nil || uid <= 0 {
		t.Fatalf("CreateUser: uid=%d err=%v", uid, err)
	}

	svcA := New(t.TempDir(), dir, nil)
	svcB := New(t.TempDir(), dir, nil)
	ctx := context.Background()

	stA, err := svcA.RebuildTenant(ctx, "domain", domID, false)
	if err != nil {
		t.Fatalf("node A RebuildTenant: %v", err)
	}
	seqAfterA := stA.OALs[0].Seq

	stB, err := svcB.RebuildTenant(ctx, "domain", domID, false)
	if err != nil {
		t.Fatalf("node B RebuildTenant: %v", err)
	}
	if stB.OALs[0].Seq != seqAfterA {
		t.Fatalf("node B seq = %d, want unchanged %d", stB.OALs[0].Seq, seqAfterA)
	}
	assertOABServedOnNodeB(t, svcB, stA.OABGUID)
}

func assertOABServedOnNodeB(t *testing.T, svcB *Service, guid string) {
	t.Helper()
	rawXML, ctype, modTime, err := svcB.OpenFile(guid, "oab.xml")
	if err != nil || ctype != "text/xml; charset=utf-8" || modTime.IsZero() {
		t.Fatalf("node B OpenFile oab.xml = (%d bytes, %q, %v, %v)", len(rawXML), ctype, modTime, err)
	}
	if !strings.Contains(string(rawXML), "<OAB>") {
		t.Fatalf("node B oab.xml missing <OAB>")
	}
	if _, _, _, badErr := svcB.OpenFile("../bad", "oab.xml"); !errors.Is(badErr, os.ErrNotExist) {
		t.Fatalf("expected os.ErrNotExist for invalid guid, got %v", badErr)
	}
}
