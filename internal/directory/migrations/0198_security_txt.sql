-- 0198_security_txt.sql
-- RFC 9116 /.well-known/security.txt global policy (domain_id=0) and optional per-domain overrides.

CREATE TABLE IF NOT EXISTS security_txt_policies (
	domain_id               BIGINT NOT NULL DEFAULT 0,
	enabled                 TINYINT(1) NOT NULL DEFAULT 0,
	sign_mode               VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'unsigned',
	contacts_json           TEXT NOT NULL,
	expires_at              BIGINT NOT NULL DEFAULT 0,
	auto_canonical          TINYINT(1) NOT NULL DEFAULT 1,
	canonical_urls_json     TEXT NOT NULL,
	publish_encryption_url  TINYINT(1) NOT NULL DEFAULT 1,
	encryption_urls_json    TEXT NOT NULL,
	acknowledgments_json    TEXT NOT NULL,
	hiring_urls_json        TEXT NOT NULL,
	policy_urls_json        TEXT NOT NULL,
	preferred_languages     VARCHAR(255) CHARACTER SET ascii NOT NULL DEFAULT '',
	comments_text           TEXT NOT NULL,
	ext_fields_json         TEXT NOT NULL,
	presigned_body          MEDIUMTEXT NOT NULL,
	pgp_public_key          MEDIUMTEXT NOT NULL,
	pgp_private_key_enc     MEDIUMTEXT NOT NULL,
	pgp_passphrase_enc      VARCHAR(512) NOT NULL DEFAULT '',
	pgp_fingerprint         VARCHAR(64) CHARACTER SET ascii NOT NULL DEFAULT '',
	pgp_key_id              VARCHAR(32) CHARACTER SET ascii NOT NULL DEFAULT '',
	pgp_algorithm           VARCHAR(32) CHARACTER SET ascii NOT NULL DEFAULT '',
	pgp_expires_at          BIGINT NOT NULL DEFAULT 0,
	updated_at              BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (domain_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
