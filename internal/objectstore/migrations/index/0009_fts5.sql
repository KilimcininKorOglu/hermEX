-- Full-text search index (SQLite FTS5) over live indexed mail messages.
-- Stored as an Expand-only table pair in imapindex.sqlite3 so existing and
-- rolling-update binaries remain compatible without bumping indexSchemaVersion.
CREATE VIRTUAL TABLE IF NOT EXISTS message_fts USING fts5(
	subject,
	sender,
	rcpt_to,
	rcpt_cc,
	rcpt_bcc,
	body,
	categories,
	att_names,
	att_text,
	tokenize='unicode61 remove_diacritics 2'
);
CREATE TABLE IF NOT EXISTS fts_meta (
	message_id INTEGER PRIMARY KEY,
	version INTEGER NOT NULL DEFAULT 1
);
