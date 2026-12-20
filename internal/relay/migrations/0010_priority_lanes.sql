-- RFC 6710 MT-PRIORITY values (-9..9) and derived relay priority lanes
-- (high / normal / bulk) for SQLite relay spool deployments.

ALTER TABLE messages   ADD COLUMN mt_priority   INTEGER NOT NULL DEFAULT 0;
ALTER TABLE messages   ADD COLUMN priority_lane TEXT    NOT NULL DEFAULT 'normal';
ALTER TABLE recipients ADD COLUMN mt_priority   INTEGER NOT NULL DEFAULT 0;
ALTER TABLE recipients ADD COLUMN priority_lane TEXT    NOT NULL DEFAULT 'normal';

CREATE INDEX IF NOT EXISTS recipients_lane_due
	ON recipients (held, delivered, delivery_started, priority_lane, next_attempt, mt_priority, id);
