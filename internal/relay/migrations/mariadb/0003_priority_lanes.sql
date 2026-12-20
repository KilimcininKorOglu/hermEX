-- RFC 6710 MT-PRIORITY values (-9..9) and derived relay priority lanes
-- (high / normal / bulk) for MariaDB relay spool deployments.

ALTER TABLE relay_messages
	ADD COLUMN IF NOT EXISTS mt_priority TINYINT NOT NULL DEFAULT 0,
	ADD COLUMN IF NOT EXISTS priority_lane VARCHAR(16) NOT NULL DEFAULT 'normal';

ALTER TABLE relay_recipients
	ADD COLUMN IF NOT EXISTS mt_priority TINYINT NOT NULL DEFAULT 0,
	ADD COLUMN IF NOT EXISTS priority_lane VARCHAR(16) NOT NULL DEFAULT 'normal';

CREATE INDEX IF NOT EXISTS idx_relay_recipients_lane_claim
	ON relay_recipients (held, delivered, delivery_started, priority_lane, next_attempt, mt_priority, id);
