-- 0035_item_version_history.sql
-- Tracks append-only edit history snapshots for contacts, calendar events,
-- tasks, and public-folder posts separately from eDiscovery legal-hold versions
-- (message_versions / is_deleted=3).
CREATE TABLE IF NOT EXISTS item_revisions (
	revision_id   INTEGER PRIMARY KEY AUTOINCREMENT,
	message_id    INTEGER NOT NULL,
	folder_id     INTEGER NOT NULL,
	item_kind     TEXT NOT NULL,
	revision_num  INTEGER NOT NULL,
	change_number INTEGER NOT NULL,
	actor         TEXT NOT NULL DEFAULT '',
	source        TEXT NOT NULL DEFAULT '',
	summary       TEXT NOT NULL DEFAULT '',
	snapshot_json TEXT NOT NULL,
	created_at    INTEGER NOT NULL,
	FOREIGN KEY (message_id) REFERENCES messages (message_id) ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_item_revisions_msg ON item_revisions(message_id, revision_num DESC);
CREATE INDEX IF NOT EXISTS idx_item_revisions_created ON item_revisions(created_at);
