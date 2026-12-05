package tlscert

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"

	"hermex/internal/directory"
)

func openTLSCertTestDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("HERMEX_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("HERMEX_TEST_MYSQL_DSN not set; skipping MariaDB tlscert test")
	}
	cfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatalf("parse DSN: %v", err)
	}
	cfg.DBName += "_tlscert"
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
	t.Cleanup(func() { closeTLSCertDB(t, db) })
	return db
}

func closeTLSCertDB(t *testing.T, db *sql.DB) {
	t.Helper()
	if err := db.Close(); err != nil {
		t.Errorf("close db: %v", err)
	}
}

func openTLSCertTestDir(t *testing.T) *directory.SQLDirectory {
	t.Helper()
	db := openTLSCertTestDB(t)
	dir := directory.NewSQL(db)
	dir.SetKeySecret([]byte("tlscert-sqlstorage-wrapping-key32"))
	if err := dir.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if res, eErr := db.Exec("DELETE FROM acme_storage"); eErr != nil || res == nil {
		t.Fatalf("clean acme_storage: err=%v res=%v", eErr, res)
	}
	return dir
}

func TestSQLStorageContractAndLegacyImport(t *testing.T) {
	dir := openTLSCertTestDir(t)
	st := NewSQLStorage(dir)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	legacyDir := t.TempDir()
	siteDir := filepath.Join(legacyDir, "acme", "ca", "sites", "mail.example.test")
	lockDir := filepath.Join(legacyDir, "locks")
	if err := os.MkdirAll(siteDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(lockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	crtPath := filepath.Join(siteDir, "mail.example.test.crt")
	if err := os.WriteFile(crtPath, []byte("LEGACY-CERT"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lockDir, "old.lock"), []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}

	moved, err := MigrateLegacyACMEDir(ctx, st, legacyDir, nil)
	if err != nil || moved != 1 {
		t.Fatalf("MigrateLegacyACMEDir = (%d, %v), want (1, nil)", moved, err)
	}
	if _, statErr := os.Stat(crtPath + ".migrated"); statErr != nil {
		t.Fatalf("expected .migrated file: %v", statErr)
	}
	again, err := MigrateLegacyACMEDir(ctx, st, legacyDir, nil)
	if err != nil || again != 0 {
		t.Fatalf("second MigrateLegacyACMEDir = (%d, %v), want (0, nil)", again, err)
	}

	assertSQLStorageCRUD(t, ctx, st)
	assertSQLStorageLocksAndDelete(t, ctx, st)
}

func assertSQLStorageCRUD(t *testing.T, ctx context.Context, st *SQLStorage) {
	t.Helper()
	const key = "acme/ca/sites/mail.example.test/mail.example.test.crt"
	got, err := st.Load(ctx, key)
	if err != nil || !bytes.Equal(got, []byte("LEGACY-CERT")) {
		t.Fatalf("Load migrated = (%q, %v)", got, err)
	}
	if err := st.Store(ctx, "../bad-key", []byte("x")); err == nil {
		t.Fatal("expected invalid traversal key to fail")
	}
	if !st.Exists(ctx, key) {
		t.Fatal("expected Exists=true for migrated key")
	}
	keys, err := st.List(ctx, "acme/ca/sites", true)
	if err != nil || !slices.Contains(keys, key) {
		t.Fatalf("List = (%v, %v)", keys, err)
	}
	info, err := st.Stat(ctx, key)
	if err != nil || !info.IsTerminal || info.Size != int64(len("LEGACY-CERT")) {
		t.Fatalf("Stat = (%+v, %v)", info, err)
	}
}

func assertSQLStorageLocksAndDelete(t *testing.T, ctx context.Context, st *SQLStorage) {
	t.Helper()
	if err := st.Lock(ctx, "acme:test-lock"); err != nil {
		t.Fatalf("Lock: %v", err)
	}
	st2 := NewSQLStorage(st.dir)
	ctxBusy, cancelBusy := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancelBusy()
	if busyErr := st2.Lock(ctxBusy, "acme:test-lock"); busyErr == nil {
		t.Fatal("expected cross-node ACME Lock contention to time out")
	}
	if err := st.Unlock(ctx, "acme:test-lock"); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	if err := st2.Lock(ctx, "acme:test-lock"); err != nil {
		t.Fatalf("Lock after Unlock: %v", err)
	}
	if err := st2.Unlock(ctx, "acme:test-lock"); err != nil {
		t.Fatalf("Unlock st2: %v", err)
	}
	assertSQLStorageDeleteAndCancelledLock(t, ctx, st)
}

func assertSQLStorageDeleteAndCancelledLock(t *testing.T, ctx context.Context, st *SQLStorage) {
	t.Helper()
	const key = "acme/ca/sites/mail.example.test/mail.example.test.crt"
	if err := st.Delete(ctx, "acme/ca/sites/mail.example.test"); err != nil {
		t.Fatalf("Delete prefix: %v", err)
	}
	if _, err := st.Load(ctx, key); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Load after delete = %v, want fs.ErrNotExist", err)
	}
	ctxExp, cancel := context.WithTimeout(ctx, 5*time.Millisecond)
	cancel()
	if err := st.Lock(ctxExp, "acme:cancelled"); err == nil {
		t.Fatal("expected Lock with cancelled ctx to fail")
	}
}
