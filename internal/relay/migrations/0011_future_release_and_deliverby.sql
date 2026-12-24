-- RFC 4865 FUTURERELEASE and RFC 2852 DELIVERBY metadata for SQLite relay spools.

ALTER TABLE messages ADD COLUMN future_release_request TEXT    NOT NULL DEFAULT '';
ALTER TABLE messages ADD COLUMN release_at             INTEGER NOT NULL DEFAULT 0;
ALTER TABLE messages ADD COLUMN deliver_by_at          INTEGER NOT NULL DEFAULT 0;
ALTER TABLE messages ADD COLUMN deliver_by_mode        TEXT    NOT NULL DEFAULT '';
ALTER TABLE messages ADD COLUMN deliver_by_trace       INTEGER NOT NULL DEFAULT 0;
ALTER TABLE messages ADD COLUMN is_local_release       INTEGER NOT NULL DEFAULT 0;

ALTER TABLE recipients ADD COLUMN deliver_by_notified INTEGER NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS messages_release_at
	ON messages (release_at, envelope_from);
