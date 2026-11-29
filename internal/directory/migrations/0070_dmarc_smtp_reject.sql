-- DMARC p=reject rejection at SMTP DATA phase: when enabled by an operator,
-- incoming messages that fail DMARC under an enforcing reject policy are rejected
-- during the SMTP DATA phase with 550 5.7.1 instead of being quarantined to Junk.
-- Default is 0 (disabled: safe quarantine behavior).
ALTER TABLE antispam_settings ADD COLUMN IF NOT EXISTS dmarc_smtp_reject TINYINT(1) NOT NULL DEFAULT 0;
