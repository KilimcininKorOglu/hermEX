-- Add periodic auto-sync scheduling columns to ldap_bindings and track
-- directory-applied GAL visibility hiding separately from manual flags.
ALTER TABLE ldap_bindings
	ADD COLUMN IF NOT EXISTS sync_interval_minutes INT UNSIGNED NOT NULL DEFAULT 0,
	ADD COLUMN IF NOT EXISTS last_synced_at BIGINT NOT NULL DEFAULT 0;

ALTER TABLE users
	ADD COLUMN IF NOT EXISTS ldap_hidden TINYINT(1) NOT NULL DEFAULT 0;
