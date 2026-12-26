-- 0174_sieve_extensions.sql
-- Sieve enotify (RFC 5435) policy settings on sieve_settings and centralized
-- Sieve extlists (RFC 6134) tables for operator- and domain-managed lists.

ALTER TABLE sieve_settings
	ADD COLUMN IF NOT EXISTS enotify_max_per_message INT NOT NULL DEFAULT 5,
	ADD COLUMN IF NOT EXISTS enotify_webhook_enabled TINYINT(1) NOT NULL DEFAULT 0,
	ADD COLUMN IF NOT EXISTS enotify_webhook_allow_internal TINYINT(1) NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS sieve_ext_lists (
	id          BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
	domain_id   BIGINT NOT NULL DEFAULT 0,
	name        VARCHAR(128) NOT NULL,
	description VARCHAR(255) NOT NULL DEFAULT '',
	enabled     TINYINT(1) NOT NULL DEFAULT 1,
	updated_at  BIGINT NOT NULL DEFAULT 0,
	UNIQUE KEY uq_sieve_ext_list_domain_name (domain_id, name),
	KEY idx_sieve_ext_list_domain (domain_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS sieve_ext_list_members (
	id         BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
	list_id    BIGINT NOT NULL,
	value      VARCHAR(320) NOT NULL,
	note       VARCHAR(255) NOT NULL DEFAULT '',
	created_at BIGINT NOT NULL DEFAULT 0,
	UNIQUE KEY uq_sieve_ext_list_member (list_id, value),
	CONSTRAINT fk_sieve_ext_list_members_list
		FOREIGN KEY (list_id) REFERENCES sieve_ext_lists(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
