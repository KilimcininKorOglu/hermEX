-- 0162_verp_bounce_hygiene.sql
-- Adds VERP bounce tracking tables, singleton hygiene settings, and per-member mute state.

CREATE TABLE IF NOT EXISTS verp_bounce_settings (
	id TINYINT NOT NULL PRIMARY KEY,
	enabled TINYINT(1) NOT NULL DEFAULT 1,
	hard_bounce_threshold INT NOT NULL DEFAULT 3,
	window_days INT NOT NULL DEFAULT 30,
	token_ttl_days INT NOT NULL DEFAULT 14,
	default_action VARCHAR(16) NOT NULL DEFAULT 'mute',
	notify_list_owner TINYINT(1) NOT NULL DEFAULT 1,
	suppress_mail_merge TINYINT(1) NOT NULL DEFAULT 1,
	event_retention_days INT NOT NULL DEFAULT 90,
	updated_at BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT IGNORE INTO verp_bounce_settings (
	id, enabled, hard_bounce_threshold, window_days, token_ttl_days,
	default_action, notify_list_owner, suppress_mail_merge, event_retention_days, updated_at
) VALUES (
	1, 1, 3, 30, 14,
	'mute', 1, 1, 90, 0
);

CREATE TABLE IF NOT EXISTS verp_envelopes (
	id BIGINT AUTO_INCREMENT PRIMARY KEY,
	source_type VARCHAR(16) NOT NULL,
	source_addr VARCHAR(255) NOT NULL,
	recipient VARCHAR(255) NOT NULL,
	domain VARCHAR(255) NOT NULL,
	orig_sender VARCHAR(255) NOT NULL DEFAULT '',
	created_at BIGINT NOT NULL DEFAULT 0,
	expires_at BIGINT NOT NULL DEFAULT 0,
	KEY idx_verp_env_source_rcpt (source_type, source_addr, recipient),
	KEY idx_verp_env_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS verp_bounce_events (
	id BIGINT AUTO_INCREMENT PRIMARY KEY,
	envelope_id BIGINT NOT NULL DEFAULT 0,
	source_type VARCHAR(16) NOT NULL,
	source_addr VARCHAR(255) NOT NULL,
	recipient VARCHAR(255) NOT NULL,
	smtp_code INT NOT NULL DEFAULT 0,
	enhanced_status VARCHAR(16) NOT NULL DEFAULT '',
	is_hard TINYINT(1) NOT NULL DEFAULT 0,
	diagnostic VARCHAR(512) NOT NULL DEFAULT '',
	action_taken VARCHAR(24) NOT NULL DEFAULT 'recorded',
	created_at BIGINT NOT NULL DEFAULT 0,
	KEY idx_verp_events_lookup (source_type, source_addr, recipient, is_hard, created_at),
	KEY idx_verp_events_created (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS verp_member_states (
	id BIGINT AUTO_INCREMENT PRIMARY KEY,
	source_type VARCHAR(16) NOT NULL,
	source_addr VARCHAR(255) NOT NULL,
	recipient VARCHAR(255) NOT NULL,
	hard_bounce_count INT NOT NULL DEFAULT 0,
	last_bounce_at BIGINT NOT NULL DEFAULT 0,
	last_status VARCHAR(16) NOT NULL DEFAULT '',
	last_reason VARCHAR(512) NOT NULL DEFAULT '',
	muted TINYINT(1) NOT NULL DEFAULT 0,
	removed TINYINT(1) NOT NULL DEFAULT 0,
	owner_notified TINYINT(1) NOT NULL DEFAULT 0,
	muted_at BIGINT NOT NULL DEFAULT 0,
	reset_at BIGINT NOT NULL DEFAULT 0,
	updated_at BIGINT NOT NULL DEFAULT 0,
	UNIQUE KEY uq_verp_member (source_type, source_addr, recipient),
	KEY idx_verp_member_muted (source_type, source_addr, muted)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
