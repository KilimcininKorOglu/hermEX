-- 0160_sensitivity_labels.sql
-- Adds enterprise sensitivity labels, singleton policy settings, and DLP label action columns.

CREATE TABLE IF NOT EXISTS sensitivity_label_settings (
	id TINYINT NOT NULL PRIMARY KEY,
	enabled TINYINT(1) NOT NULL DEFAULT 1,
	require_label TINYINT(1) NOT NULL DEFAULT 0,
	default_label_id VARCHAR(64) NOT NULL DEFAULT '',
	auto_encrypt_enabled TINYINT(1) NOT NULL DEFAULT 1,
	updated_at BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT IGNORE INTO sensitivity_label_settings (
	id, enabled, require_label, default_label_id, auto_encrypt_enabled, updated_at
) VALUES (
	1, 1, 0, '', 1, 0
);

CREATE TABLE IF NOT EXISTS sensitivity_labels (
	id BIGINT AUTO_INCREMENT PRIMARY KEY,
	label_uuid VARCHAR(64) NOT NULL,
	name VARCHAR(128) NOT NULL,
	description VARCHAR(512) NOT NULL DEFAULT '',
	level INT NOT NULL DEFAULT 0,
	color VARCHAR(16) NOT NULL DEFAULT '#2563eb',
	mapi_sensitivity TINYINT NOT NULL DEFAULT 0,
	irm_template_uuid VARCHAR(64) NOT NULL DEFAULT '',
	auto_encrypt_mode VARCHAR(16) NOT NULL DEFAULT 'none',
	watermark_enabled TINYINT(1) NOT NULL DEFAULT 0,
	watermark_text VARCHAR(255) NOT NULL DEFAULT '',
	external_policy VARCHAR(24) NOT NULL DEFAULT 'allow',
	is_builtin TINYINT(1) NOT NULL DEFAULT 0,
	enabled TINYINT(1) NOT NULL DEFAULT 1,
	sort_order INT NOT NULL DEFAULT 0,
	created_at BIGINT NOT NULL DEFAULT 0,
	updated_at BIGINT NOT NULL DEFAULT 0,
	UNIQUE KEY uq_sensitivity_labels_uuid (label_uuid),
	UNIQUE KEY uq_sensitivity_labels_name (name),
	KEY idx_sensitivity_labels_order (enabled, sort_order, level)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT IGNORE INTO sensitivity_labels (
	label_uuid, name, description, level, color, mapi_sensitivity,
	irm_template_uuid, auto_encrypt_mode, watermark_enabled, watermark_text,
	external_policy, is_builtin, enabled, sort_order, created_at, updated_at
) VALUES
	('11111111-1111-4111-8111-000000000001', 'Public', 'Approved for public distribution.', 0, '#16a34a', 0, '', 'none', 0, '', 'allow', 1, 1, 10, 0, 0),
	('11111111-1111-4111-8111-000000000002', 'Internal', 'Intended for internal organization members only.', 1, '#2563eb', 0, '', 'none', 0, '', 'allow', 1, 1, 20, 0, 0),
	('11111111-1111-4111-8111-000000000003', 'Confidential', 'Sensitive business data, warns on external delivery and prefers encryption.', 2, '#d97706', 3, '', 'preferred', 1, '', 'warn', 1, 1, 30, 0, 0),
	('11111111-1111-4111-8111-000000000004', 'Strictly Confidential', 'Highly restricted data, blocks external delivery and requires encryption.', 3, '#dc2626', 3, '', 'required', 1, '', 'block', 1, 1, 40, 0, 0);

ALTER TABLE dlp_rules
	ADD COLUMN IF NOT EXISTS apply_sensitivity_label VARCHAR(64) NOT NULL DEFAULT '',
	ADD COLUMN IF NOT EXISTS require_encryption TINYINT(1) NOT NULL DEFAULT 0;
