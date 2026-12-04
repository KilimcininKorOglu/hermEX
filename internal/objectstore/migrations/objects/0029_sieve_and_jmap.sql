-- 0029_sieve_and_jmap.sql
-- Per-mailbox RFC 5228/5804/9661 Sieve scripts and RFC 8620/8621/9219 JMAP
-- state, temporary uploaded blobs, and email submission records.
-- Each CREATE and its indexes are separate statements for the SQLite runner.

CREATE TABLE IF NOT EXISTS sieve_scripts (
	script_id  INTEGER PRIMARY KEY AUTOINCREMENT,
	name       TEXT COLLATE NOCASE NOT NULL UNIQUE,
	script     TEXT NOT NULL,
	is_active  INTEGER NOT NULL DEFAULT 0,
	size_bytes INTEGER NOT NULL,
	updated_at INTEGER NOT NULL,
	change_seq INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sieve_changes (
	seq       INTEGER PRIMARY KEY AUTOINCREMENT,
	script_id INTEGER NOT NULL,
	op        TEXT NOT NULL DEFAULT 'update',
	deleted   INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS jmap_blobs (
	blob_id    TEXT PRIMARY KEY,
	media_type TEXT NOT NULL,
	size_bytes INTEGER NOT NULL,
	data       BLOB NOT NULL,
	expires_at INTEGER NOT NULL,
	created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS jmap_blobs_expires_idx ON jmap_blobs(expires_at);

CREATE TABLE IF NOT EXISTS jmap_submissions (
	submission_id        TEXT PRIMARY KEY,
	identity_id          TEXT NOT NULL,
	email_id             TEXT NOT NULL,
	thread_id            TEXT NOT NULL,
	envelope_from        TEXT NOT NULL,
	envelope_to_json     TEXT NOT NULL,
	send_at              INTEGER NOT NULL,
	undo_status          TEXT NOT NULL,
	delivery_status_json TEXT NOT NULL,
	change_seq           INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS jmap_state_log (
	seq         INTEGER PRIMARY KEY AUTOINCREMENT,
	entity_type TEXT NOT NULL,
	entity_id   TEXT NOT NULL,
	op          TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS jmap_state_type_seq_idx ON jmap_state_log(entity_type, seq);
