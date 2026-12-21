package migrate

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

func mustExecCompatSQL(t *testing.T, db *sql.DB, query string) {
	t.Helper()
	res, err := db.Exec(query)
	if err != nil || res == nil {
		t.Fatalf("exec %q: err=%v res=%v", query, err, res)
	}
}
func TestSQLiteExpandAllowsOlderBinaryAndContractBlocks(t *testing.T) {
	db := openSQLite(t)
	ctx := context.Background()

	v1 := []Migration{
		{Version: 1, Steps: []string{`CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)`}},
	}
	v2Expand := append(append([]Migration(nil), v1...),
		Migration{Version: 2, Steps: []string{`ALTER TABLE items ADD COLUMN tag TEXT DEFAULT ''`}},
	)
	v3Contract := append(append([]Migration(nil), v2Expand...),
		Migration{Version: 3, MinCompatible: 3, Steps: []string{`CREATE TABLE items_v3 (id INTEGER PRIMARY KEY)`}},
	)

	if err := Run(ctx, &SQLiteDriver{DB: db, Ver: UserVersion()}, 0, v2Expand); err != nil {
		t.Fatalf("run v2 expand: %v", err)
	}
	if err := Run(ctx, &SQLiteDriver{DB: db, Ver: UserVersion()}, 0, v1); err != nil {
		t.Fatalf("v1 binary should accept v2 expand schema: %v", err)
	}

	if err := Run(ctx, &SQLiteDriver{DB: db, Ver: UserVersion()}, 0, v3Contract); err != nil {
		t.Fatalf("run v3 contract: %v", err)
	}
	for idx, set := range [][]Migration{v1, v2Expand} {
		err := Run(ctx, &SQLiteDriver{DB: db, Ver: UserVersion()}, 0, set)
		if !errors.Is(err, ErrDowngrade) {
			t.Fatalf("old binary %d should fail with ErrDowngrade after contract, got %v", idx+1, err)
		}
	}
}

func TestSQLiteLockedCompatibleExpandAccepted(t *testing.T) {
	db := openSQLite(t)
	db.SetMaxOpenConns(1)
	reads := 0
	ver := SQLiteVersion{
		Read: func(context.Context, *sql.Conn) (State, error) {
			reads++
			if reads == 1 {
				return State{}, nil
			}
			return State{Version: 5, MinCompatible: 2}, nil
		},
		Write: UserVersion().Write,
	}
	migs := []Migration{{Version: 2, Steps: []string{`CREATE TABLE t (id INTEGER PRIMARY KEY)`}}}
	if err := Run(context.Background(), &SQLiteDriver{DB: db, Ver: ver}, 0, migs); err != nil {
		t.Fatalf("expected compatible locked expand to pass, got %v", err)
	}
	mustExecCompatSQL(t, db, `BEGIN IMMEDIATE`)
	mustExecCompatSQL(t, db, `ROLLBACK`)
}

func TestMySQLExpandAndContractRollingUpdate(t *testing.T) {
	db := openMySQL(t)
	ctx := context.Background()

	// Seed a legacy schema_migrations table without min_compatible column.
	mustExecCompatSQL(t, db, `CREATE TABLE schema_migrations (version INT UNSIGNED NOT NULL PRIMARY KEY, applied_at BIGINT NOT NULL)`)
	mustExecCompatSQL(t, db, `CREATE TABLE mt1 (id INT UNSIGNED PRIMARY KEY) ENGINE=InnoDB`)
	mustExecCompatSQL(t, db, `INSERT INTO schema_migrations (version, applied_at) VALUES (1, 100)`)

	v1 := []Migration{{Version: 1, Steps: []string{`CREATE TABLE IF NOT EXISTS mt1 (id INT UNSIGNED PRIMARY KEY) ENGINE=InnoDB`}}}
	v2Expand := append(append([]Migration(nil), v1...),
		Migration{Version: 2, Steps: []string{`ALTER TABLE mt1 ADD COLUMN IF NOT EXISTS note VARCHAR(32) NOT NULL DEFAULT ''`}},
	)
	v3Contract := append(append([]Migration(nil), v2Expand...),
		Migration{Version: 3, MinCompatible: 3, Steps: []string{`ALTER TABLE mt1 DROP COLUMN note`}},
	)

	if err := Run(ctx, &MySQLDriver{DB: db}, 0, v2Expand); err != nil {
		t.Fatalf("mysql v2 expand: %v", err)
	}
	if err := Run(ctx, &MySQLDriver{DB: db}, 0, v1); err != nil {
		t.Fatalf("mysql v1 binary should accept v2 expand: %v", err)
	}

	if err := Run(ctx, &MySQLDriver{DB: db}, 0, v3Contract); err != nil {
		t.Fatalf("mysql v3 contract: %v", err)
	}
	if err := Run(ctx, &MySQLDriver{DB: db}, 0, v2Expand); !errors.Is(err, ErrDowngrade) {
		t.Fatalf("mysql v2 binary should fail with ErrDowngrade after contract, got %v", err)
	}
}

func TestMySQLCustomTableAndLockIsolation(t *testing.T) {
	db := openMySQL(t)
	mustExecCompatSQL(t, db, `DROP TABLE IF EXISTS custom_relay_migrations`)
	mustExecCompatSQL(t, db, `DROP TABLE IF EXISTS custom_relay_t`)
	t.Cleanup(func() {
		mustExecCompatSQL(t, db, `DROP TABLE IF EXISTS custom_relay_migrations`)
		mustExecCompatSQL(t, db, `DROP TABLE IF EXISTS custom_relay_t`)
	})

	drv := &MySQLDriver{DB: db, Table: "custom_relay_migrations", LockName: "hermex_test_custom_lock"}
	migs := []Migration{{Version: 1, Steps: []string{`CREATE TABLE IF NOT EXISTS custom_relay_t (id INT PRIMARY KEY)`}}}
	if err := Run(context.Background(), drv, 0, migs); err != nil {
		t.Fatalf("custom MySQLDriver Run failed: %v", err)
	}
	var gotVer int
	if err := db.QueryRow(`SELECT version FROM custom_relay_migrations ORDER BY version DESC LIMIT 1`).Scan(&gotVer); err != nil || gotVer != 1 {
		t.Fatalf("custom_relay_migrations version = %d (err %v), want 1", gotVer, err)
	}

	badDrv := &MySQLDriver{DB: db, Table: "bad;table"}
	if err := Run(context.Background(), badDrv, 0, migs); err == nil {
		t.Fatal("invalid table identifier should be rejected")
	}
	var afterVer int
	if err := db.QueryRow(`SELECT version FROM custom_relay_migrations ORDER BY version DESC LIMIT 1`).Scan(&afterVer); err != nil || afterVer != 1 {
		t.Fatalf("custom_relay_migrations changed after invalid table refusal: %d (err %v), want 1", afterVer, err)
	}
}

func TestLoadFSDirectivesAndErrors(t *testing.T) {
	fsys := fstest.MapFS{
		"m/0001_init.sql":     {Data: []byte("CREATE TABLE t (id INT);")},
		"m/0002_expand.sql":   {Data: []byte("ALTER TABLE t ADD COLUMN a TEXT;")},
		"m/0003_compat.sql":   {Data: []byte("-- migrate:min_compatible=2\nALTER TABLE t ADD COLUMN b TEXT;")},
		"m/0004_contract.sql": {Data: []byte("-- migrate:contract\nDROP TABLE old_t;")},
	}
	migs, err := LoadFS(fsys, "m")
	if err != nil {
		t.Fatalf("LoadFS valid failed: %v", err)
	}
	sum := Summary(0, migs)
	if sum.Version != 4 || sum.MinCompatible != 4 {
		t.Fatalf("Summary = %+v, want {4 4}", sum)
	}
	if migs[2].MinCompatible != 2 || migs[3].MinCompatible != 4 {
		t.Fatalf("unexpected directives: %+v", migs)
	}

	badFS := []fstest.MapFS{
		{"m/0002_bad.sql": {Data: []byte("-- migrate:unknown\nSELECT 1;")}},
		{"m/0002_bad.sql": {Data: []byte("-- migrate:min_compatible=5\nSELECT 1;")}},
		{"m/0002_bad.sql": {Data: []byte("-- migrate:contract\n-- migrate:min_compatible=1\nSELECT 1;")}},
	}
	for idx := range badFS {
		if loaded, err := LoadFS(badFS[idx], "m"); err == nil {
			t.Errorf("badFS[%d] should fail, got %+v", idx, loaded)
		}
	}
}

func TestRepoMigrationsBreakingDDLHaveContract(t *testing.T) {
	dirs := []struct {
		path     string
		baseline int
	}{
		{"../directory/migrations", 1},
		{"../relay/migrations", 1},
		{"../relay/migrations/mariadb", 1},
		{"migrations/objects", 25},
		{"migrations/index", 5},
	}
	for idx := range dirs {
		d := dirs[idx]
		resolved := d.path
		if !filepath.IsAbs(resolved) {
			info, statErr := os.Stat(resolved)
			if info == nil && os.IsNotExist(statErr) {
				resolved = filepath.Join("..", "objectstore", d.path)
			}
		}
		assertBreakingMigrationsMarked(t, resolved, d.baseline)
	}
}

func assertBreakingMigrationsMarked(t *testing.T, dir string, baseline int) {
	t.Helper()
	migs, err := LoadFS(os.DirFS(dir), ".")
	if err != nil {
		t.Fatalf("LoadFS(%s): %v", dir, err)
	}
	for idx := range migs {
		m := migs[idx]
		if m.Version == baseline {
			continue
		}
		if HasBreakingDDL(m.Steps) && m.MinCompatible != m.Version {
			t.Errorf("%s v%d has breaking DDL without -- migrate:contract", dir, m.Version)
		}
	}
}

func TestMySQLDriverScopesDefaultLockByDatabase(t *testing.T) {
	shortA := scopedMySQLLockName("hermex_test_a")
	shortB := scopedMySQLLockName("hermex_test_b")
	if shortA == defaultMySQLMigrateLock || shortA == shortB {
		t.Fatalf("expected distinct scoped lock names, got %q and %q", shortA, shortB)
	}
	longA := scopedMySQLLockName(strings.Repeat("a", 80))
	longB := scopedMySQLLockName(strings.Repeat("b", 80))
	if len(longA) > maxMySQLLockNameLen || len(longB) > maxMySQLLockNameLen || longA == longB {
		t.Fatalf("long scoped names invalid: %q (%d), %q (%d)", longA, len(longA), longB, len(longB))
	}

	db := openMySQL(t)
	assertScopedMySQLLockHeld(t, db)
}

func assertScopedMySQLLockHeld(t *testing.T, db *sql.DB) {
	t.Helper()
	ctx := context.Background()
	var dbName string
	if err := db.QueryRowContext(ctx, "SELECT DATABASE()").Scan(&dbName); err != nil {
		t.Fatalf("read DATABASE(): %v", err)
	}
	drv := &MySQLDriver{DB: db}
	if _, err := drv.Lock(ctx); err != nil {
		t.Fatalf("Lock: %v", err)
	}
	defer func() {
		if err := drv.Unlock(ctx, true); err != nil {
			t.Errorf("Unlock: %v", err)
		}
	}()
	var scopedOwner, globalOwner sql.NullInt64
	if err := db.QueryRowContext(ctx, "SELECT IS_USED_LOCK(?)", scopedMySQLLockName(dbName)).Scan(&scopedOwner); err != nil {
		t.Fatalf("query scoped lock: %v", err)
	}
	if err := db.QueryRowContext(ctx, "SELECT IS_USED_LOCK(?)", defaultMySQLMigrateLock).Scan(&globalOwner); err != nil {
		t.Fatalf("query global lock: %v", err)
	}
	if !scopedOwner.Valid || globalOwner.Valid {
		t.Fatalf("unexpected lock owners: scoped=%v global=%v", scopedOwner, globalOwner)
	}
}
