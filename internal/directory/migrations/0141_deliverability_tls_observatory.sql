-- Post-quantum hybrid TLS preference, trace curve/bounce columns, and daily
-- TLS handshake observatory counters.

ALTER TABLE tls_settings
	ADD COLUMN IF NOT EXISTS pqc_enabled TINYINT(1) NOT NULL DEFAULT 1 AFTER smime_cipher;

ALTER TABLE message_traces
	ADD COLUMN IF NOT EXISTS tls_curve VARCHAR(64) CHARACTER SET ascii NOT NULL DEFAULT '' AFTER tls_cipher,
	ADD COLUMN IF NOT EXISTS bounce_category VARCHAR(48) CHARACTER SET ascii NOT NULL DEFAULT '' AFTER status_detail;

ALTER TABLE message_trace_events
	ADD COLUMN IF NOT EXISTS tls_curve VARCHAR(64) CHARACTER SET ascii NOT NULL DEFAULT '' AFTER tls_cipher,
	ADD COLUMN IF NOT EXISTS bounce_category VARCHAR(48) CHARACTER SET ascii NOT NULL DEFAULT '' AFTER smtp_code;

CREATE TABLE IF NOT EXISTS tls_observatory_daily (
	day         CHAR(10) CHARACTER SET ascii NOT NULL,
	direction   VARCHAR(16) CHARACTER SET ascii NOT NULL,
	protocol    VARCHAR(24) CHARACTER SET ascii NOT NULL,
	domain_id   BIGINT UNSIGNED NOT NULL DEFAULT 0,
	tls_version VARCHAR(24) CHARACTER SET ascii NOT NULL DEFAULT '',
	tls_curve   VARCHAR(64) CHARACTER SET ascii NOT NULL DEFAULT '',
	tls_policy  VARCHAR(32) CHARACTER SET ascii NOT NULL DEFAULT '',
	outcome     VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'success',
	sessions    BIGINT UNSIGNED NOT NULL DEFAULT 0,
	PRIMARY KEY (day, direction, protocol, domain_id, tls_version, tls_curve, tls_policy, outcome),
	KEY idx_tls_obs_day_dom (day, domain_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
