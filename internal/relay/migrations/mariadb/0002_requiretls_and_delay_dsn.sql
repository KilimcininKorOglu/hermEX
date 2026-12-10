-- RFC 8689 REQUIRETLS flag per message and RFC 3461/3464 DELAY DSN state
-- per recipient for MariaDB relay spool deployments.

ALTER TABLE relay_messages
	ADD COLUMN IF NOT EXISTS require_tls TINYINT(1) NOT NULL DEFAULT 0;

ALTER TABLE relay_recipients
	ADD COLUMN IF NOT EXISTS delay_notified TINYINT(1) NOT NULL DEFAULT 0;
