-- 0146_recipient_routing_matrix.sql
-- Adds wildcard subdomain and regex-based recipient routing matrix rules and hit logs.

CREATE TABLE IF NOT EXISTS recipient_routing_rules (
	id BIGINT AUTO_INCREMENT PRIMARY KEY,
	domain_id INT UNSIGNED NOT NULL,
	domain_name VARCHAR(255) NOT NULL,
	name VARCHAR(128) NOT NULL,
	priority INT NOT NULL DEFAULT 100,
	enabled TINYINT(1) NOT NULL DEFAULT 1,
	domain_match_mode VARCHAR(32) NOT NULL DEFAULT 'exact',
	domain_pattern VARCHAR(255) NOT NULL DEFAULT '',
	local_match_mode VARCHAR(32) NOT NULL DEFAULT 'any',
	local_pattern VARCHAR(255) NOT NULL DEFAULT '*',
	sender_pattern VARCHAR(255) NOT NULL DEFAULT '',
	apply_to_existing TINYINT(1) NOT NULL DEFAULT 0,
	delivery_mode VARCHAR(32) NOT NULL DEFAULT 'override',
	target_type VARCHAR(32) NOT NULL,
	target_value VARCHAR(320) NOT NULL DEFAULT '',
	target_folder VARCHAR(255) NOT NULL DEFAULT '',
	target_inbound_route_id BIGINT NULL,
	relay_priority INT NULL,
	reject_reason VARCHAR(255) NOT NULL DEFAULT '',
	add_headers_json TEXT NOT NULL,
	stop_processing TINYINT(1) NOT NULL DEFAULT 1,
	hit_count BIGINT NOT NULL DEFAULT 0,
	last_hit_at BIGINT NOT NULL DEFAULT 0,
	note VARCHAR(512) NOT NULL DEFAULT '',
	created_at BIGINT NOT NULL DEFAULT 0,
	updated_at BIGINT NOT NULL DEFAULT 0,
	CONSTRAINT fk_rrm_domain FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE,
	KEY idx_rrm_domain_enabled_prio (domain_name, enabled, priority, id),
	KEY idx_rrm_domain_id_prio (domain_id, priority, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS recipient_routing_hits (
	id BIGINT AUTO_INCREMENT PRIMARY KEY,
	rule_id BIGINT NOT NULL,
	rule_name VARCHAR(128) NOT NULL,
	domain_id INT UNSIGNED NOT NULL,
	domain_name VARCHAR(255) NOT NULL,
	envelope_from VARCHAR(320) NOT NULL DEFAULT '',
	original_recipient VARCHAR(320) NOT NULL,
	resolved_target VARCHAR(320) NOT NULL DEFAULT '',
	target_type VARCHAR(32) NOT NULL,
	target_folder VARCHAR(255) NOT NULL DEFAULT '',
	action VARCHAR(32) NOT NULL,
	remote_ip VARCHAR(64) NOT NULL DEFAULT '',
	occurred_at BIGINT NOT NULL,
	KEY idx_rrm_hits_dom_time (domain_id, occurred_at),
	KEY idx_rrm_hits_rule_time (rule_id, occurred_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
