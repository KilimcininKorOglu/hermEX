-- 0031_ews_events.sql
-- Stores a bounded journal of mailbox item and folder change events for EWS
-- Subscribe / GetEvents watermarks, MovedEvent, CopiedEvent, NewMailEvent, and
-- FreeBusyChangedEvent across restarts and protocols.
CREATE TABLE IF NOT EXISTS ews_events (
	seq           INTEGER PRIMARY KEY AUTOINCREMENT,
	event_type    TEXT NOT NULL,
	folder_id     INTEGER NOT NULL,
	item_id       INTEGER NOT NULL,
	old_folder_id INTEGER NOT NULL DEFAULT 0,
	old_item_id   INTEGER NOT NULL DEFAULT 0,
	is_folder     INTEGER NOT NULL DEFAULT 0,
	occurred_at   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ews_events_seq ON ews_events(seq);
