-- 0163_system_email_template_lang.sql
-- Adds per-language overrides ('', 'en', 'tr') to system_email_templates.
ALTER TABLE system_email_templates
    ADD COLUMN IF NOT EXISTS lang VARCHAR(8) NOT NULL DEFAULT '' AFTER kind;

ALTER TABLE system_email_templates
    DROP INDEX IF EXISTS uq_system_email_tpl,
    ADD UNIQUE KEY uq_system_email_tpl (scope_type, scope_id, kind, lang),
    DROP INDEX IF EXISTS idx_set_kind_scope,
    ADD INDEX idx_set_kind_scope (kind, lang, scope_type, scope_id);
