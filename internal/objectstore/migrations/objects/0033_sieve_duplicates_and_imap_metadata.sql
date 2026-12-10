-- 0033_sieve_duplicates_and_imap_metadata.sql
-- Per-mailbox RFC 7352 Sieve duplicate-check store and RFC 5464/6785 IMAP mailbox METADATA.
-- Each statement is separated by semicolon for the SQLite migration runner.

CREATE TABLE IF NOT EXISTS sieve_duplicates (
	hash       TEXT PRIMARY KEY,
	created_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sieve_duplicates_expires ON sieve_duplicates(expires_at);

CREATE TABLE IF NOT EXISTS imap_metadata (
	folder_id  INTEGER NOT NULL,
	entry_name TEXT COLLATE NOCASE NOT NULL,
	value      TEXT NOT NULL,
	updated_at INTEGER NOT NULL,
	PRIMARY KEY (folder_id, entry_name)
);
