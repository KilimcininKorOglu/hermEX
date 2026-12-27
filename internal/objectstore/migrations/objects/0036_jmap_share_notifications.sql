-- 0036_jmap_share_notifications.sql
-- RFC 9670 ShareNotification records per mailbox store.
CREATE TABLE IF NOT EXISTS jmap_share_notifications (
	id                TEXT PRIMARY KEY,
	created_at        INTEGER NOT NULL,
	changed_by_name   TEXT NOT NULL DEFAULT '',
	changed_by_email  TEXT NOT NULL DEFAULT '',
	changed_by_pid    TEXT NOT NULL DEFAULT '',
	object_type       TEXT NOT NULL,
	object_account_id TEXT NOT NULL,
	object_id         TEXT NOT NULL,
	old_rights_json   TEXT NOT NULL DEFAULT 'null',
	new_rights_json   TEXT NOT NULL DEFAULT 'null',
	name              TEXT NOT NULL DEFAULT '',
	change_seq        INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS jmap_share_notif_seq_idx ON jmap_share_notifications(change_seq);
