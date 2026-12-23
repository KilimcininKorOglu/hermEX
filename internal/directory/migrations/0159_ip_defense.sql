-- 0159_ip_defense.sql
-- Adds built-in fail2ban-style automatic IP/CIDR banning, allowlists, shared counters, and event logs.

CREATE TABLE IF NOT EXISTS ip_defense_settings (
	id TINYINT NOT NULL PRIMARY KEY,
	enabled TINYINT(1) NOT NULL DEFAULT 1,
	auth_fail_threshold INT NOT NULL DEFAULT 15,
	rcpt_enum_threshold INT NOT NULL DEFAULT 10,
	vrfy_enum_threshold INT NOT NULL DEFAULT 5,
	web_enum_threshold INT NOT NULL DEFAULT 10,
	window_seconds INT NOT NULL DEFAULT 600,
	ban_step1_seconds INT NOT NULL DEFAULT 900,
	ban_step2_seconds INT NOT NULL DEFAULT 3600,
	ban_step3_seconds INT NOT NULL DEFAULT 86400,
	ban_escalation_window_hours INT NOT NULL DEFAULT 24,
	tarpit_enabled TINYINT(1) NOT NULL DEFAULT 1,
	tarpit_base_ms INT NOT NULL DEFAULT 500,
	tarpit_max_ms INT NOT NULL DEFAULT 5000,
	tarpit_max_concurrent INT NOT NULL DEFAULT 64,
	exempt_loopback TINYINT(1) NOT NULL DEFAULT 1,
	exempt_private TINYINT(1) NOT NULL DEFAULT 0,
	event_retention_days INT NOT NULL DEFAULT 30,
	updated_at BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT IGNORE INTO ip_defense_settings (
	id, enabled, auth_fail_threshold, rcpt_enum_threshold, vrfy_enum_threshold,
	web_enum_threshold, window_seconds, ban_step1_seconds, ban_step2_seconds,
	ban_step3_seconds, ban_escalation_window_hours, tarpit_enabled,
	tarpit_base_ms, tarpit_max_ms, tarpit_max_concurrent,
	exempt_loopback, exempt_private, event_retention_days, updated_at
) VALUES (
	1, 1, 15, 10, 5,
	10, 600, 900, 3600,
	86400, 24, 1,
	500, 5000, 64,
	1, 0, 30, 0
);

CREATE TABLE IF NOT EXISTS ip_defense_bans (
	id BIGINT AUTO_INCREMENT PRIMARY KEY,
	target VARCHAR(64) NOT NULL,
	reason VARCHAR(512) NOT NULL DEFAULT '',
	source VARCHAR(16) NOT NULL DEFAULT 'auto',
	protocol VARCHAR(32) NOT NULL DEFAULT '',
	kind VARCHAR(32) NOT NULL DEFAULT '',
	hit_count INT NOT NULL DEFAULT 1,
	escalation_level INT NOT NULL DEFAULT 1,
	permanent TINYINT(1) NOT NULL DEFAULT 0,
	first_seen_at BIGINT NOT NULL DEFAULT 0,
	last_seen_at BIGINT NOT NULL DEFAULT 0,
	expires_at BIGINT NOT NULL DEFAULT 0,
	created_by VARCHAR(255) NOT NULL DEFAULT '',
	UNIQUE KEY uq_ip_defense_bans_target (target),
	KEY idx_ip_defense_bans_expires (permanent, expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS ip_defense_allowlist (
	id BIGINT AUTO_INCREMENT PRIMARY KEY,
	target VARCHAR(64) NOT NULL,
	note VARCHAR(512) NOT NULL DEFAULT '',
	created_by VARCHAR(255) NOT NULL DEFAULT '',
	created_at BIGINT NOT NULL DEFAULT 0,
	UNIQUE KEY uq_ip_defense_allowlist_target (target)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS ip_defense_counters (
	client_key VARCHAR(64) NOT NULL,
	kind VARCHAR(32) NOT NULL,
	hit_count INT NOT NULL DEFAULT 1,
	window_start BIGINT NOT NULL DEFAULT 0,
	last_hit_at BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (client_key, kind),
	KEY idx_ip_defense_counters_last (last_hit_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS ip_defense_events (
	id BIGINT AUTO_INCREMENT PRIMARY KEY,
	client_key VARCHAR(64) NOT NULL,
	remote_ip VARCHAR(64) NOT NULL DEFAULT '',
	protocol VARCHAR(32) NOT NULL DEFAULT '',
	kind VARCHAR(32) NOT NULL DEFAULT '',
	action VARCHAR(32) NOT NULL,
	target_user VARCHAR(255) NOT NULL DEFAULT '',
	reason VARCHAR(512) NOT NULL DEFAULT '',
	escalation_level INT NOT NULL DEFAULT 0,
	expires_at BIGINT NOT NULL DEFAULT 0,
	occurred_at BIGINT NOT NULL DEFAULT 0,
	KEY idx_ip_defense_events_time (occurred_at),
	KEY idx_ip_defense_events_client (client_key, occurred_at),
	KEY idx_ip_defense_events_kind (kind, occurred_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
