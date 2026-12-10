-- 0100_jmap_extensions.sql
-- JMAP RFC 8620/8291/8887/9404 operational settings and active push index.

ALTER TABLE jmap_settings
	ADD COLUMN IF NOT EXISTS push_enabled TINYINT(1) NOT NULL DEFAULT 1,
	ADD COLUMN IF NOT EXISTS websocket_enabled TINYINT(1) NOT NULL DEFAULT 1,
	ADD COLUMN IF NOT EXISTS max_size_blob_set BIGINT NOT NULL DEFAULT 52428800,
	ADD COLUMN IF NOT EXISTS max_push_subscriptions INT NOT NULL DEFAULT 16;

CREATE INDEX IF NOT EXISTS idx_jmap_push_active ON jmap_push_subscriptions (verified, expires_at);
