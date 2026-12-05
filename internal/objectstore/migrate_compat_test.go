package objectstore

import (
	"errors"
	"fmt"
	"testing"

	"hermex/internal/migrate"
)

func simulateExpandedStoreVersions(t *testing.T, dir string, ver, objMin, idxMin int) {
	t.Helper()
	s, err := OpenExisting(dir)
	if err != nil {
		t.Fatalf("OpenExisting baseline: %v", err)
	}
	mustExecStoreCompat(t, s, ver, objMin, idxMin)
	if err := s.Close(); err != nil {
		t.Fatalf("Close after simulated expand: %v", err)
	}
}

func mustExecStoreCompat(t *testing.T, s *Store, ver, objMin, idxMin int) {
	t.Helper()
	queries := []struct {
		target string
		sql    string
		args   []any
	}{
		{"obj", `UPDATE configurations SET config_value=? WHERE config_id=?`, []any{ver, cfgSchemaVersion}},
		{"obj", `INSERT INTO configurations (config_id, config_value) VALUES (?, ?) ON CONFLICT(config_id) DO UPDATE SET config_value=excluded.config_value`, []any{cfgMinCompatSchemaVersion, objMin}},
		{"idx", fmt.Sprintf(`PRAGMA user_version=%d`, ver), nil},
		{"idx", fmt.Sprintf(`PRAGMA application_id=%d`, idxMin), nil},
	}
	for idx := range queries {
		q := queries[idx]
		db := s.objdb
		if q.target == "idx" {
			db = s.idxdb
		}
		res, err := db.Exec(q.sql, q.args...)
		if err != nil || res == nil {
			t.Fatalf("%s exec %q: err=%v res=%v", q.target, q.sql, err, res)
		}
	}
}

func TestObjectStoreExpandAllowsCurrentBinaryAndContractBlocks(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open initial: %v", err)
	}
	closeLoggedStore(t, s)

	latestObj := migrate.Summary(objectSchemaVersion, objectMigrations).Version
	latestIdx := migrate.Summary(indexSchemaVersion, indexMigrations).Version
	simulateExpandedStoreVersions(t, dir, 99, latestObj, latestIdx)

	s3, err := OpenExisting(dir)
	if err != nil {
		t.Fatalf("current binary should accept Expand mailbox schema, got %v", err)
	}
	if res, err := s3.objdb.Exec(`UPDATE configurations SET config_value=99 WHERE config_id=?`, cfgMinCompatSchemaVersion); err != nil || res == nil {
		t.Fatalf("update contract minCompat: err=%v res=%v", err, res)
	}
	closeLoggedStore(t, s3)

	if s4, err := OpenExisting(dir); !errors.Is(err, migrate.ErrDowngrade) {
		if s4 != nil {
			closeLoggedStore(t, s4)
		}
		t.Fatalf("expected ErrDowngrade after objectstore contract, got %v", err)
	}
}

func TestObjectStoreIndexContractBlocksOlderBinary(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open initial: %v", err)
	}
	if res, err := s.idxdb.Exec(`PRAGMA user_version=99`); err != nil || res == nil {
		t.Fatalf("set user_version: err=%v res=%v", err, res)
	}
	if res, err := s.idxdb.Exec(`PRAGMA application_id=99`); err != nil || res == nil {
		t.Fatalf("set application_id: err=%v res=%v", err, res)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	if s2, err := OpenExisting(dir); !errors.Is(err, migrate.ErrDowngrade) {
		if s2 != nil {
			closeLoggedStore(t, s2)
		}
		t.Fatalf("expected ErrDowngrade after index contract, got %v", err)
	}
}

func closeLoggedStore(t *testing.T, s *Store) {
	t.Helper()
	if err := s.Close(); err != nil {
		t.Errorf("close store: %v", err)
	}
}
