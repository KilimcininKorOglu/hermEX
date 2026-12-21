ALTER TABLE irm_settings
	ADD COLUMN IF NOT EXISTS external_policy VARCHAR(32) NOT NULL DEFAULT 'allow_with_headers',
	ADD COLUMN IF NOT EXISTS enforce_imap_pop3_jmap TINYINT(1) NOT NULL DEFAULT 1,
	ADD COLUMN IF NOT EXISTS watermark_enabled TINYINT(1) NOT NULL DEFAULT 1,
	ADD COLUMN IF NOT EXISTS watermark_text VARCHAR(255) NOT NULL DEFAULT '{email} | {template} | {date}',
	ADD COLUMN IF NOT EXISTS watermark_opacity INT NOT NULL DEFAULT 14;

ALTER TABLE irm_templates
	ADD COLUMN IF NOT EXISTS watermark_enabled TINYINT(1) NOT NULL DEFAULT 1,
	ADD COLUMN IF NOT EXISTS watermark_text VARCHAR(255) NOT NULL DEFAULT '',
	ADD COLUMN IF NOT EXISTS is_builtin TINYINT(1) NOT NULL DEFAULT 0;

INSERT IGNORE INTO irm_templates (
	template_uuid, name, description,
	edit_allowed, reply_allowed, reply_all_allowed, forward_allowed,
	modify_recipients_allowed, extract_allowed, print_allowed, export_allowed,
	programmatic_access_allowed, content_expiry_days,
	watermark_enabled, watermark_text, is_builtin,
	enabled, created_at, updated_at
) VALUES (
	'00000000-0000-0000-0000-000000000000',
	'Do Not Forward',
	'Recipients cannot forward, print, copy, or export this message.',
	0, 1, 1, 0,
	0, 0, 0, 0,
	0, 0,
	1, '', 1,
	1, 0, 0
);
