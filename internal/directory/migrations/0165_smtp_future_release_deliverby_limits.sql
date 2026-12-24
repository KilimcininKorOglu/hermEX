-- 0165_smtp_future_release_deliverby_limits.sql
-- Adds operator-editable RFC 4865 FUTURERELEASE, RFC 2852 DELIVERBY, and
-- RFC 9422 LIMITS settings to relay_settings.

ALTER TABLE relay_settings
	ADD COLUMN IF NOT EXISTS future_release_enabled TINYINT(1) NOT NULL DEFAULT 1,
	ADD COLUMN IF NOT EXISTS future_release_max_seconds INT NOT NULL DEFAULT 604800,
	ADD COLUMN IF NOT EXISTS future_release_user_quota INT NOT NULL DEFAULT 50,
	ADD COLUMN IF NOT EXISTS future_release_system_quota INT NOT NULL DEFAULT 1000,
	ADD COLUMN IF NOT EXISTS deliverby_enabled TINYINT(1) NOT NULL DEFAULT 1,
	ADD COLUMN IF NOT EXISTS deliverby_min_seconds INT NOT NULL DEFAULT 60,
	ADD COLUMN IF NOT EXISTS smtp_mail_max INT NOT NULL DEFAULT 100,
	ADD COLUMN IF NOT EXISTS smtp_rcpt_max INT NOT NULL DEFAULT 1000,
	ADD COLUMN IF NOT EXISTS smtp_rcpt_domain_max INT NOT NULL DEFAULT 100;
