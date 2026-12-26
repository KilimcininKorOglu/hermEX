-- 0175_ldap_server.sql
-- Read-only LDAP / LDAPS directory server policy, scoped service bind accounts,
-- and per-domain _ldap._tcp / _ldaps._tcp DNS SRV publication toggle.

CREATE TABLE IF NOT EXISTS ldap_server_settings (
	id                 INT NOT NULL PRIMARY KEY,
	enabled            TINYINT(1) NOT NULL DEFAULT 0,
	require_tls        TINYINT(1) NOT NULL DEFAULT 1,
	allow_user_bind    TINYINT(1) NOT NULL DEFAULT 0,
	allow_anonymous    TINYINT(1) NOT NULL DEFAULT 0,
	max_results        INT NOT NULL DEFAULT 500,
	max_search_seconds INT NOT NULL DEFAULT 15,
	updated_at         BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT IGNORE INTO ldap_server_settings
	(id, enabled, require_tls, allow_user_bind, allow_anonymous, max_results, max_search_seconds, updated_at)
VALUES
	(1, 0, 1, 0, 0, 500, 15, 0);

CREATE TABLE IF NOT EXISTS ldap_service_binds (
	id               BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
	name             VARCHAR(64) NOT NULL,
	org_id           BIGINT NOT NULL DEFAULT 0,
	domain_id        BIGINT NOT NULL DEFAULT 0,
	bind_dn          VARCHAR(255) NOT NULL,
	password_hash    VARCHAR(255) NOT NULL,
	description      VARCHAR(255) NOT NULL DEFAULT '',
	enabled          TINYINT(1) NOT NULL DEFAULT 1,
	include_contacts TINYINT(1) NOT NULL DEFAULT 1,
	include_rooms    TINYINT(1) NOT NULL DEFAULT 1,
	include_groups   TINYINT(1) NOT NULL DEFAULT 1,
	last_bind_at     BIGINT NOT NULL DEFAULT 0,
	created_at       BIGINT NOT NULL DEFAULT 0,
	updated_at       BIGINT NOT NULL DEFAULT 0,
	UNIQUE KEY uq_ldap_service_bind_dn (bind_dn),
	KEY idx_ldap_service_bind_org (org_id),
	KEY idx_ldap_service_bind_domain (domain_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

ALTER TABLE domains
	ADD COLUMN IF NOT EXISTS ldap_srv_enabled TINYINT(1) NOT NULL DEFAULT 0;
