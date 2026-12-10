-- 0102_transport_security_and_uribl.sql
-- Adds domain DANE TLSA enablement, antispam URIBL settings, relay DSN delay interval,
-- outbound S/MIME 4.0 cipher selection, and operator-managed BIMI VMC root CAs.

ALTER TABLE domains
	ADD COLUMN IF NOT EXISTS dane_enabled TINYINT(1) NOT NULL DEFAULT 0;

ALTER TABLE antispam_settings
	ADD COLUMN IF NOT EXISTS uribl_hit INT NOT NULL DEFAULT 5,
	ADD COLUMN IF NOT EXISTS uribl_zones VARCHAR(1024) NOT NULL DEFAULT '';

ALTER TABLE relay_settings
	ADD COLUMN IF NOT EXISTS dsn_delay_seconds INT NOT NULL DEFAULT 14400;

ALTER TABLE tls_settings
	ADD COLUMN IF NOT EXISTS smime_cipher VARCHAR(32) NOT NULL DEFAULT 'aes-256-gcm';

CREATE TABLE IF NOT EXISTS bimi_root_cas (
	id                 BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
	label              VARCHAR(255) NOT NULL,
	cert_pem           MEDIUMTEXT NOT NULL,
	fingerprint_sha256 CHAR(64) NOT NULL,
	created_at         BIGINT NOT NULL,
	UNIQUE KEY uq_bimi_root_cas_fp (fingerprint_sha256)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
