-- 0145_spam_traps.sql
-- Adds SMTP honeypot / spam trap settings, trap addresses, temporary blocked IPs, and hit logs.

CREATE TABLE IF NOT EXISTS spam_trap_settings (
	id TINYINT NOT NULL PRIMARY KEY,
	enabled TINYINT(1) NOT NULL DEFAULT 1,
	default_smtp_action VARCHAR(16) NOT NULL DEFAULT 'sink',
	drop_mixed_recipients TINYINT(1) NOT NULL DEFAULT 0,
	auto_train_bayes TINYINT(1) NOT NULL DEFAULT 1,
	bayes_weight INT NOT NULL DEFAULT 2,
	bayes_dedup_hours INT NOT NULL DEFAULT 24,
	auto_block_ip TINYINT(1) NOT NULL DEFAULT 1,
	block_ip_threshold INT NOT NULL DEFAULT 1,
	block_ip_ttl_hours INT NOT NULL DEFAULT 24,
	auto_block_domain TINYINT(1) NOT NULL DEFAULT 1,
	block_domain_threshold INT NOT NULL DEFAULT 2,
	block_window_minutes INT NOT NULL DEFAULT 60,
	protect_free_providers TINYINT(1) NOT NULL DEFAULT 1,
	exempt_ips_json TEXT NOT NULL,
	exempt_domains_json TEXT NOT NULL,
	alert_target_ids_json TEXT NOT NULL,
	hit_retention_days INT NOT NULL DEFAULT 90,
	updated_at BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT IGNORE INTO spam_trap_settings (
	id, enabled, default_smtp_action, drop_mixed_recipients,
	auto_train_bayes, bayes_weight, bayes_dedup_hours,
	auto_block_ip, block_ip_threshold, block_ip_ttl_hours,
	auto_block_domain, block_domain_threshold, block_window_minutes,
	protect_free_providers, exempt_ips_json, exempt_domains_json,
	alert_target_ids_json, hit_retention_days, updated_at
) VALUES (
	1, 1, 'sink', 0,
	1, 2, 24,
	1, 1, 24,
	1, 2, 60,
	1, '[]', '[]',
	'[]', 90, 0
);

CREATE TABLE IF NOT EXISTS spam_traps (
	id BIGINT AUTO_INCREMENT PRIMARY KEY,
	domain_id BIGINT NOT NULL,
	address VARCHAR(255) NOT NULL,
	trap_type VARCHAR(16) NOT NULL DEFAULT 'pristine',
	smtp_action VARCHAR(16) NOT NULL DEFAULT '',
	enabled TINYINT(1) NOT NULL DEFAULT 1,
	note VARCHAR(512) NOT NULL DEFAULT '',
	hit_count BIGINT NOT NULL DEFAULT 0,
	last_hit_at BIGINT NOT NULL DEFAULT 0,
	created_by VARCHAR(255) NOT NULL DEFAULT '',
	created_at BIGINT NOT NULL DEFAULT 0,
	updated_at BIGINT NOT NULL DEFAULT 0,
	UNIQUE KEY uq_spam_traps_address (address),
	KEY idx_spam_traps_domain (domain_id, enabled)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS spam_trap_blocked_ips (
	id BIGINT AUTO_INCREMENT PRIMARY KEY,
	ip VARCHAR(64) NOT NULL,
	reason VARCHAR(512) NOT NULL DEFAULT '',
	hit_count INT NOT NULL DEFAULT 1,
	first_hit_at BIGINT NOT NULL DEFAULT 0,
	last_hit_at BIGINT NOT NULL DEFAULT 0,
	expires_at BIGINT NOT NULL DEFAULT 0,
	created_by VARCHAR(255) NOT NULL DEFAULT '',
	UNIQUE KEY uq_spam_trap_blocked_ips_ip (ip),
	KEY idx_spam_trap_blocked_ips_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS spam_trap_hits (
	id BIGINT AUTO_INCREMENT PRIMARY KEY,
	trap_id BIGINT NOT NULL,
	domain_id BIGINT NOT NULL,
	trap_address VARCHAR(255) NOT NULL,
	trap_type VARCHAR(16) NOT NULL,
	remote_ip VARCHAR(64) NOT NULL DEFAULT '',
	helo VARCHAR(255) NOT NULL DEFAULT '',
	mail_from VARCHAR(255) NOT NULL DEFAULT '',
	sender_domain VARCHAR(255) NOT NULL DEFAULT '',
	subject VARCHAR(512) NOT NULL DEFAULT '',
	message_id VARCHAR(255) NOT NULL DEFAULT '',
	body_sha256 CHAR(64) NOT NULL DEFAULT '',
	message_size INT NOT NULL DEFAULT 0,
	smtp_action VARCHAR(16) NOT NULL DEFAULT 'sink',
	bayes_trained TINYINT(1) NOT NULL DEFAULT 0,
	bayes_skipped_reason VARCHAR(64) NOT NULL DEFAULT '',
	ip_blocked TINYINT(1) NOT NULL DEFAULT 0,
	domain_blocked TINYINT(1) NOT NULL DEFAULT 0,
	blocked_pattern VARCHAR(255) NOT NULL DEFAULT '',
	mixed_recipients TINYINT(1) NOT NULL DEFAULT 0,
	occurred_at BIGINT NOT NULL DEFAULT 0,
	KEY idx_spam_trap_hits_time (occurred_at),
	KEY idx_spam_trap_hits_domain (domain_id, occurred_at),
	KEY idx_spam_trap_hits_ip (remote_ip, occurred_at),
	KEY idx_spam_trap_hits_sender_dom (sender_domain, occurred_at),
	KEY idx_spam_trap_hits_sha (body_sha256, occurred_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
