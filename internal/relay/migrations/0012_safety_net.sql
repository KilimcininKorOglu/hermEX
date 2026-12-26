-- Post-delivery Safety Net recovery store for SQLite relay spools.

CREATE TABLE IF NOT EXISTS safety_net (
	id               INTEGER PRIMARY KEY AUTOINCREMENT,
	kind             TEXT    NOT NULL,
	node_id          INTEGER NOT NULL DEFAULT 0,
	envelope_from    TEXT    NOT NULL DEFAULT '',
	recipient        TEXT    NOT NULL,
	recipient_domain TEXT    NOT NULL DEFAULT '',
	message_id_hdr   TEXT    NOT NULL DEFAULT '',
	subject          TEXT    NOT NULL DEFAULT '',
	body             BLOB    NOT NULL,
	size_bytes       INTEGER NOT NULL,
	sha256           TEXT    NOT NULL,
	target_host      TEXT    NOT NULL DEFAULT '',
	source_queue_id  INTEGER NOT NULL DEFAULT 0,
	delivered_at     INTEGER NOT NULL,
	expires_at       INTEGER NOT NULL,
	replay_count     INTEGER NOT NULL DEFAULT 0,
	last_replayed_at INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS safety_net_expires ON safety_net (expires_at);
CREATE INDEX IF NOT EXISTS safety_net_filter  ON safety_net (delivered_at, kind, recipient_domain, id);
CREATE INDEX IF NOT EXISTS safety_net_rcpt    ON safety_net (recipient, delivered_at);
CREATE INDEX IF NOT EXISTS safety_net_msgid   ON safety_net (message_id_hdr);
