-- 0144_relay_priority_lanes.sql
-- Adds RFC 6710 MT-PRIORITY relay lane weights, per-lane retry backoffs,
-- and optional per-domain default relay priority.

ALTER TABLE relay_settings
	ADD COLUMN IF NOT EXISTS lane_high_weight INT NOT NULL DEFAULT 60,
	ADD COLUMN IF NOT EXISTS lane_normal_weight INT NOT NULL DEFAULT 30,
	ADD COLUMN IF NOT EXISTS lane_bulk_weight INT NOT NULL DEFAULT 10,
	ADD COLUMN IF NOT EXISTS high_backoff_seconds INT NOT NULL DEFAULT 60,
	ADD COLUMN IF NOT EXISTS bulk_backoff_seconds INT NOT NULL DEFAULT 900;

ALTER TABLE domains
	ADD COLUMN IF NOT EXISTS default_relay_priority TINYINT NULL DEFAULT NULL;
