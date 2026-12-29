-- Expand: automatic GeoIP MMDB update settings and per-node pod status tracking.
-- Disabled by default so existing offline behavior is preserved until configured.
CREATE TABLE IF NOT EXISTS geoip_update_settings (
	id                 TINYINT NOT NULL PRIMARY KEY,
	enabled            TINYINT(1) NOT NULL DEFAULT 0,
	source_mode        VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'maxmind',
	edition_id         VARCHAR(64) CHARACTER SET ascii NOT NULL DEFAULT 'GeoLite2-City',
	account_id         VARCHAR(128) NOT NULL DEFAULT '',
	license_key_enc    TEXT NOT NULL,
	custom_url         VARCHAR(1024) NOT NULL DEFAULT '',
	checksum_url       VARCHAR(1024) NOT NULL DEFAULT '',
	expected_sha256    VARCHAR(64) CHARACTER SET ascii NOT NULL DEFAULT '',
	allow_internal_url TINYINT(1) NOT NULL DEFAULT 0,
	interval_hours     INT NOT NULL DEFAULT 168,
	updated_at         BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT IGNORE INTO geoip_update_settings (
	id, enabled, source_mode, edition_id, account_id, license_key_enc,
	custom_url, checksum_url, expected_sha256, allow_internal_url, interval_hours, updated_at
) VALUES (
	1, 0, 'maxmind', 'GeoLite2-City', '', '',
	'', '', '', 0, 168, 0
);

CREATE TABLE IF NOT EXISTS geoip_update_status (
	node_id         INT UNSIGNED NOT NULL PRIMARY KEY,
	target_path     VARCHAR(512) NOT NULL DEFAULT '',
	last_attempt_at BIGINT NOT NULL DEFAULT 0,
	last_success_at BIGINT NOT NULL DEFAULT 0,
	last_sha256     VARCHAR(64) CHARACTER SET ascii NOT NULL DEFAULT '',
	last_size_bytes BIGINT NOT NULL DEFAULT 0,
	last_error      VARCHAR(512) NOT NULL DEFAULT '',
	updated_at      BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
