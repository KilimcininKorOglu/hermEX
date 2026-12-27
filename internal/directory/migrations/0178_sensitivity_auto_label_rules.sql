-- 0178_sensitivity_auto_label_rules.sql
-- Adds automatic sensitivity label classification rules supporting DLP detectors,
-- regex/keyword/document rules, attachment filters, and recommend/apply modes.

CREATE TABLE IF NOT EXISTS sensitivity_auto_label_rules (
	id BIGINT AUTO_INCREMENT PRIMARY KEY,
	name VARCHAR(128) NOT NULL,
	scope_type VARCHAR(16) NOT NULL DEFAULT 'global',
	scope_id BIGINT NOT NULL DEFAULT 0,
	priority INT NOT NULL DEFAULT 100,
	enabled TINYINT(1) NOT NULL DEFAULT 1,
	direction VARCHAR(16) NOT NULL DEFAULT 'any',
	mode VARCHAR(16) NOT NULL DEFAULT 'recommend',
	label_uuid VARCHAR(64) NOT NULL,
	detectors_json MEDIUMTEXT NOT NULL,
	exceptions_json MEDIUMTEXT NOT NULL,
	allow_downgrade TINYINT(1) NOT NULL DEFAULT 0,
	override_manual TINYINT(1) NOT NULL DEFAULT 0,
	stop_processing TINYINT(1) NOT NULL DEFAULT 0,
	policy_tip VARCHAR(512) NOT NULL DEFAULT '',
	notify_user TINYINT(1) NOT NULL DEFAULT 0,
	created_at BIGINT NOT NULL DEFAULT 0,
	updated_at BIGINT NOT NULL DEFAULT 0,
	KEY idx_sens_auto_rules_eval (enabled, scope_type, priority, id),
	KEY idx_sens_auto_rules_label (label_uuid)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
