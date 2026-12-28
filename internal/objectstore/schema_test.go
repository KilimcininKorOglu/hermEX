package objectstore

import (
	"database/sql"
	"path/filepath"
	"slices"
	"testing"
)

// tableNames lists user tables (excluding sqlite internal ones) in a database.
func tableNames(t *testing.T, db *sql.DB) []string {
	t.Helper()
	rows, err := db.Query(
		`SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, rows)
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		names = append(names, n)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return names
}

// objectTargetVersion is the highest object-store schema version this binary
// supports: the baseline carried forward by every forward migration. A fresh
// store is migrated up to it on open, so it is the version a freshly created
// store records and the threshold above which a store is refused as too new.
func objectTargetVersion() int {
	target := objectSchemaVersion
	for _, m := range objectMigrations {
		if m.Version > target {
			target = m.Version
		}
	}
	return target
}

func TestOpenCreatesSchema(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "alice")
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, s)

	wantObjects := []string{
		"allocated_eids", "attachment_properties", "attachments", "autoreply_ts",
		"configurations", "dav_dead_props", "ews_events", "folder_properties", "folders", "foreign_named_props",
		"imap_metadata", "item_revisions", "jmap_blobs", "jmap_calendar_notifications", "jmap_email_keywords", "jmap_query_snapshots",
		"jmap_share_notifications", "jmap_state_log", "jmap_submissions",
		"message_changes", "message_properties", "message_versions", "messages", "msgtime_index",
		"named_properties", "permissions", "public_read_state", "receive_table",
		"recipients", "recipients_properties", "replguidmap", "rss_feed_items", "rss_feeds", "rss_meta", "rules",
		"search_result", "search_scopes", "sieve_changes", "sieve_duplicates", "sieve_scripts", "store_properties",
		"subscription_actions",
	}
	slices.Sort(wantObjects)
	if got := tableNames(t, s.objdb); !slices.Equal(got, wantObjects) {
		t.Errorf("object store tables:\n got  %v\n want %v", got, wantObjects)
	}

	wantIndex := []string{
		"folders", "fts_meta", "mapping", "message_fts",
		"message_fts_config", "message_fts_content", "message_fts_data",
		"message_fts_docsize", "message_fts_idx", "messages", "vanished",
	}
	if got := tableNames(t, s.idxdb); !slices.Equal(got, wantIndex) {
		t.Errorf("index tables:\n got  %v\n want %v", got, wantIndex)
	}

	// The schema version is recorded on the object store root.
	var v int
	if err := s.objdb.QueryRow(`SELECT config_value FROM configurations WHERE config_id=?`, cfgSchemaVersion).Scan(&v); err != nil {
		t.Fatal(err)
	}
	if want := objectTargetVersion(); v != want {
		t.Errorf("object schema version = %d, want %d", v, want)
	}
}

// setObjectVersion overwrites the recorded object-store schema version and
// minimum-compatible floor directly, to simulate a database written by a
// different Contract or pre-baseline binary.
func setObjectVersion(t *testing.T, dir string, v int) {
	t.Helper()
	db, err := sql.Open("sqlite", dsn(filepath.Join(dir, "objects.sqlite3")))
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, db)
	if _, err := db.Exec(`UPDATE configurations SET config_value=? WHERE config_id=?`, v, cfgSchemaVersion); err != nil {
		t.Fatal(err)
	}
	if res, err := db.Exec(
		`INSERT INTO configurations (config_id, config_value) VALUES (?, ?)
		 ON CONFLICT(config_id) DO UPDATE SET config_value=excluded.config_value`,
		cfgMinCompatSchemaVersion, v); err != nil || res == nil {
		t.Fatalf("update minCompat: err=%v res=%v", err, res)
	}
}

// objectVersionOnDisk reads the recorded object-store schema version without
// opening the store, so a refused open can be checked for leaving it alone.
func objectVersionOnDisk(t *testing.T, dir string) int {
	t.Helper()
	db, err := sql.Open("sqlite", dsn(filepath.Join(dir, "objects.sqlite3")))
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, db)
	var v int
	if err := db.QueryRow(`SELECT config_value FROM configurations WHERE config_id=?`, cfgSchemaVersion).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// TestOpenRefusesNewerSchema proves a store recorded newer than this binary is
// refused rather than opened, the downgrade guard that protects data written
// under a schema the binary does not understand.
func TestOpenRefusesNewerSchema(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "future")
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	mustClose(t, s)
	target := objectTargetVersion()
	setObjectVersion(t, dir, target+1)
	if s, err := Open(dir); err == nil {
		mustClose(t, s)
		t.Fatalf("opened a store at version %d (binary supports %d); want refusal", target+1, target)
	}
	wantEq(t, "recorded version after the refusal", objectVersionOnDisk(t, dir), target+1)
}

// TestOpenRefusesPreBaselineSchema proves a store below the baseline, a
// disposable pre-migration dev schema, is still refused.
func TestOpenRefusesPreBaselineSchema(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ancient")
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	mustClose(t, s)
	setObjectVersion(t, dir, objectSchemaVersion-1)
	if s, err := Open(dir); err == nil {
		mustClose(t, s)
		t.Fatalf("opened a pre-baseline store at version %d; want refusal", objectSchemaVersion-1)
	}
	wantEq(t, "recorded version after the refusal", objectVersionOnDisk(t, dir), objectSchemaVersion-1)
}

func TestReopenIsIdempotent(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "bob")
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	mustClose(t, s)

	s2, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer mustClose(t, s2)
	if got := tableNames(t, s2.objdb); len(got) != 42 {
		t.Errorf("object store has %d tables after reopen, want 42", len(got))
	}
}
