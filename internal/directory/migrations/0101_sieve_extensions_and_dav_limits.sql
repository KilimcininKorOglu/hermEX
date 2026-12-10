-- 0101_sieve_extensions_and_dav_limits.sql
-- Sieve vacation-seconds bounds, global/IMAPSieve scripts, IMAP server METADATA (RFC 5464/6785),
-- and CalDAV managed attachment limits (RFC 8607).

ALTER TABLE sieve_settings
	ADD COLUMN IF NOT EXISTS min_vacation_seconds INT NOT NULL DEFAULT 60,
	ADD COLUMN IF NOT EXISTS max_vacation_seconds INT NOT NULL DEFAULT 7776000,
	ADD COLUMN IF NOT EXISTS default_imapsieve_script VARCHAR(255) NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS sieve_global_scripts (
	id         BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
	domain_id  BIGINT NOT NULL DEFAULT 0,
	name       VARCHAR(255) NOT NULL,
	script     MEDIUMTEXT NOT NULL,
	updated_at BIGINT NOT NULL DEFAULT 0,
	UNIQUE KEY uq_sieve_global_domain_name (domain_id, name),
	KEY idx_sieve_global_domain (domain_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

ALTER TABLE size_limits
	ADD COLUMN IF NOT EXISTS dav_max_attachment_bytes BIGINT NOT NULL DEFAULT 0,
	ADD COLUMN IF NOT EXISTS dav_max_attachments_per_resource BIGINT NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS imap_server_metadata (
	entry_name VARCHAR(255) NOT NULL PRIMARY KEY,
	value      MEDIUMTEXT NOT NULL,
	updated_at BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
