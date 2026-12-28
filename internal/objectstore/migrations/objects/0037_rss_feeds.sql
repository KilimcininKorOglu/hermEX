-- 0037_rss_feeds.sql
-- Per-mailbox RSS/Atom subscriptions backed by read-only folders under "RSS Feeds".

CREATE TABLE IF NOT EXISTS rss_meta (
	key     TEXT PRIMARY KEY,
	val_int INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS rss_feeds (
	id                   INTEGER PRIMARY KEY AUTOINCREMENT,
	folder_id            INTEGER NOT NULL UNIQUE,
	name                 TEXT NOT NULL,
	url                  TEXT NOT NULL UNIQUE,
	etag                 TEXT NOT NULL DEFAULT '',
	last_modified        TEXT NOT NULL DEFAULT '',
	refresh_interval_sec INTEGER NOT NULL DEFAULT 3600,
	last_sync_at         INTEGER NOT NULL DEFAULT 0,
	next_sync_at         INTEGER NOT NULL DEFAULT 0,
	last_status          TEXT NOT NULL DEFAULT 'pending',
	last_error           TEXT NOT NULL DEFAULT '',
	item_count           INTEGER NOT NULL DEFAULT 0,
	created_at           INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS rss_feed_items (
	feed_id      INTEGER NOT NULL,
	entry_key    TEXT NOT NULL,
	message_id   INTEGER NOT NULL,
	published_at INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (feed_id, entry_key),
	FOREIGN KEY (feed_id) REFERENCES rss_feeds(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_rss_feed_items_published ON rss_feed_items(feed_id, published_at DESC);
