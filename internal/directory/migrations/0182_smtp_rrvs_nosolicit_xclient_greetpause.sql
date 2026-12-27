-- 0182_smtp_rrvs_nosolicit_xclient_greetpause.sql
-- Adds RFC 7293 valid_since ownership timestamps on users and aliases, and
-- dynamic operator settings on relay_settings for RRVS, NO-SOLICITING (RFC 3865),
-- XCLIENT, and greet_pause.

ALTER TABLE users
	ADD COLUMN IF NOT EXISTS valid_since BIGINT NOT NULL DEFAULT 0;

ALTER TABLE aliases
	ADD COLUMN IF NOT EXISTS valid_since BIGINT NOT NULL DEFAULT 0;

ALTER TABLE relay_settings
	ADD COLUMN IF NOT EXISTS rrvs_enabled TINYINT(1) NOT NULL DEFAULT 1,
	ADD COLUMN IF NOT EXISTS rrvs_reject_unknown TINYINT(1) NOT NULL DEFAULT 0,
	ADD COLUMN IF NOT EXISTS no_soliciting_enabled TINYINT(1) NOT NULL DEFAULT 0,
	ADD COLUMN IF NOT EXISTS no_soliciting_keywords_json TEXT NOT NULL DEFAULT '[]',
	ADD COLUMN IF NOT EXISTS xclient_trusted_cidrs_json TEXT NOT NULL DEFAULT '[]',
	ADD COLUMN IF NOT EXISTS xclient_allow_login TINYINT(1) NOT NULL DEFAULT 0,
	ADD COLUMN IF NOT EXISTS greet_pause_ms INT NOT NULL DEFAULT 0,
	ADD COLUMN IF NOT EXISTS greet_pause_exempt_cidrs_json TEXT NOT NULL DEFAULT '[]';
