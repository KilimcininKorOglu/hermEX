-- 0032_jmap_extensions.sql
-- Persistent JMAP query-result snapshots for */queryChanges (RFC 8620 §5.6),
-- per-message JMAP keywords such as $mdnsent (RFC 9007), and CalendarEventNotification records.
CREATE TABLE IF NOT EXISTS jmap_query_snapshots (
	entity_type TEXT NOT NULL,
	query_hash  TEXT NOT NULL,
	query_state TEXT NOT NULL,
	ids_json    TEXT NOT NULL,
	total       INTEGER NOT NULL,
	created_at  INTEGER NOT NULL,
	PRIMARY KEY (entity_type, query_hash, query_state)
);
CREATE INDEX IF NOT EXISTS jmap_query_snapshots_age_idx ON jmap_query_snapshots(created_at);

CREATE TABLE IF NOT EXISTS jmap_email_keywords (
	message_id INTEGER NOT NULL,
	keyword    TEXT NOT NULL,
	PRIMARY KEY (message_id, keyword)
);
CREATE INDEX IF NOT EXISTS jmap_email_keywords_kw_idx ON jmap_email_keywords(keyword, message_id);

CREATE TABLE IF NOT EXISTS jmap_calendar_notifications (
	id                TEXT PRIMARY KEY,
	created_at        INTEGER NOT NULL,
	changed_by_name   TEXT NOT NULL DEFAULT '',
	changed_by_email  TEXT NOT NULL DEFAULT '',
	notification_type TEXT NOT NULL,
	calendar_event_id TEXT NOT NULL,
	is_draft          INTEGER NOT NULL DEFAULT 0,
	event_json        TEXT NOT NULL DEFAULT '{}',
	event_diff_json   TEXT NOT NULL DEFAULT '{}',
	change_seq        INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS jmap_cal_notif_seq_idx ON jmap_calendar_notifications(change_seq);
