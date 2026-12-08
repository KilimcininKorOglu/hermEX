-- 0030_ediscovery_versions.sql
-- Tracks Copy-on-Write (Recoverable Items\Versions) snapshots preserved before
-- in-place modifications on held mailbox or public-folder items.
CREATE TABLE IF NOT EXISTS message_versions (
	version_id          INTEGER PRIMARY KEY,
	original_message_id INTEGER NOT NULL,
	reason              TEXT NOT NULL DEFAULT '',
	created_at          INTEGER NOT NULL,
	FOREIGN KEY (version_id) REFERENCES messages (message_id) ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_message_versions_orig ON message_versions(original_message_id);
