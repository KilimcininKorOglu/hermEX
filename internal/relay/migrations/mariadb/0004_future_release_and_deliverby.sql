-- RFC 4865 FUTURERELEASE and RFC 2852 DELIVERBY metadata for MariaDB relay spools.

ALTER TABLE relay_messages
	ADD COLUMN IF NOT EXISTS future_release_request VARCHAR(64) NOT NULL DEFAULT '',
	ADD COLUMN IF NOT EXISTS release_at BIGINT NOT NULL DEFAULT 0,
	ADD COLUMN IF NOT EXISTS deliver_by_at BIGINT NOT NULL DEFAULT 0,
	ADD COLUMN IF NOT EXISTS deliver_by_mode VARCHAR(8) NOT NULL DEFAULT '',
	ADD COLUMN IF NOT EXISTS deliver_by_trace TINYINT(1) NOT NULL DEFAULT 0,
	ADD COLUMN IF NOT EXISTS is_local_release TINYINT(1) NOT NULL DEFAULT 0;

ALTER TABLE relay_recipients
	ADD COLUMN IF NOT EXISTS deliver_by_notified TINYINT(1) NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_relay_messages_release_at
	ON relay_messages (release_at, envelope_from);
