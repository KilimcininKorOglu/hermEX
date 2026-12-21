-- 0148_freebusy_federation.sql
-- Adds cross-organization Free/Busy federation settings, trusted partner
-- relationships (local cross-org, remote hermEX, and Exchange EWS), and audit logs.

CREATE TABLE IF NOT EXISTS freebusy_federation_settings (
	id                 TINYINT UNSIGNED NOT NULL PRIMARY KEY,
	enabled            TINYINT(1) NOT NULL DEFAULT 0,
	token_ttl_seconds  INT NOT NULL DEFAULT 120,
	clock_skew_seconds INT NOT NULL DEFAULT 60,
	max_window_days    INT NOT NULL DEFAULT 42,
	allow_internal     TINYINT(1) NOT NULL DEFAULT 0,
	ed25519_kid        VARCHAR(64) NOT NULL DEFAULT '',
	ed25519_public_pem TEXT NULL,
	ed25519_priv_enc   TEXT NULL,
	updated_at         BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS freebusy_federation_relationships (
	id                     BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
	name                   VARCHAR(128) NOT NULL,
	source_org_id          BIGINT UNSIGNED NOT NULL DEFAULT 0,
	source_domain          VARCHAR(255) NOT NULL,
	partner_domain         VARCHAR(255) NOT NULL,
	enabled                TINYINT(1) NOT NULL DEFAULT 1,
	target_type            VARCHAR(32) NOT NULL DEFAULT 'hermex',
	target_endpoint        VARCHAR(512) NOT NULL DEFAULT '',
	auth_mode              VARCHAR(32) NOT NULL DEFAULT 'hmac',
	outbound_detail        VARCHAR(32) NOT NULL DEFAULT 'availability_only',
	inbound_detail         VARCHAR(32) NOT NULL DEFAULT 'availability_only',
	shared_secret_enc      TEXT NULL,
	prev_shared_secret_enc TEXT NULL,
	partner_jwks_url       VARCHAR(512) NOT NULL DEFAULT '',
	partner_public_key_pem TEXT NULL,
	ews_auth_user          VARCHAR(255) NOT NULL DEFAULT '',
	ews_cred_enc           TEXT NULL,
	note                   VARCHAR(512) NOT NULL DEFAULT '',
	created_at             BIGINT NOT NULL DEFAULT 0,
	updated_at             BIGINT NOT NULL DEFAULT 0,
	UNIQUE KEY uniq_fb_fed_pair (source_domain, partner_domain),
	KEY idx_fb_fed_org (source_org_id),
	KEY idx_fb_fed_partner (partner_domain)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS freebusy_federation_logs (
	id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
	relationship_id BIGINT UNSIGNED NOT NULL DEFAULT 0,
	direction       VARCHAR(16) NOT NULL,
	protocol        VARCHAR(24) NOT NULL,
	caller          VARCHAR(255) NOT NULL DEFAULT '',
	target          VARCHAR(255) NOT NULL DEFAULT '',
	source_domain   VARCHAR(255) NOT NULL DEFAULT '',
	partner_domain  VARCHAR(255) NOT NULL DEFAULT '',
	detail_level    VARCHAR(32) NOT NULL DEFAULT '',
	outcome         VARCHAR(32) NOT NULL,
	reason          VARCHAR(255) NOT NULL DEFAULT '',
	created_at      BIGINT NOT NULL DEFAULT 0,
	KEY idx_fb_fed_log_time (created_at),
	KEY idx_fb_fed_log_rel (relationship_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
