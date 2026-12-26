-- Post-delivery Safety Net retention and storage cap settings on relay_settings.

ALTER TABLE relay_settings
	ADD COLUMN IF NOT EXISTS safety_net_enabled         TINYINT(1) NOT NULL DEFAULT 1,
	ADD COLUMN IF NOT EXISTS safety_net_retention_hours INT        NOT NULL DEFAULT 48,
	ADD COLUMN IF NOT EXISTS safety_net_max_message_mb  INT        NOT NULL DEFAULT 25,
	ADD COLUMN IF NOT EXISTS safety_net_max_storage_mb  INT        NOT NULL DEFAULT 2048;
