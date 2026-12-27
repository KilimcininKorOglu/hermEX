-- 0179_lmtp_settings.sql
-- Runtime policy for the RFC 2033 LMTP server listener.

CREATE TABLE IF NOT EXISTS lmtp_settings (
	id                 INT NOT NULL PRIMARY KEY,
	enabled            TINYINT(1) NOT NULL DEFAULT 0,
	auth_required      TINYINT(1) NOT NULL DEFAULT 1,
	require_tls        TINYINT(1) NOT NULL DEFAULT 1,
	allowed_cidrs_json TEXT NOT NULL,
	updated_at         BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT IGNORE INTO lmtp_settings
	(id, enabled, auth_required, require_tls, allowed_cidrs_json, updated_at)
VALUES
	(1, 0, 1, 1, '[]', 0);
