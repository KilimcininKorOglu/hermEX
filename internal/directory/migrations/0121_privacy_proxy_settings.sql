-- Global policy row controlling the privacy-preserving Webmail remote image proxy
-- and tracking pixel / parameter blocker.

CREATE TABLE IF NOT EXISTS privacy_proxy_settings (
	id                    TINYINT UNSIGNED NOT NULL,
	enabled               TINYINT(1) NOT NULL DEFAULT 1,
	proxy_remote_images   TINYINT(1) NOT NULL DEFAULT 1,
	block_trackers        TINYINT(1) NOT NULL DEFAULT 1,
	block_1x1_at_fetch    TINYINT(1) NOT NULL DEFAULT 1,
	strip_tracking_params TINYINT(1) NOT NULL DEFAULT 1,
	max_image_bytes       INT UNSIGNED NOT NULL DEFAULT 5242880,
	http_timeout_sec      INT UNSIGNED NOT NULL DEFAULT 10,
	cache_ttl_sec         INT UNSIGNED NOT NULL DEFAULT 3600,
	allow_internal_http   TINYINT(1) NOT NULL DEFAULT 0,
	custom_block_domains  MEDIUMTEXT NOT NULL,
	custom_allow_domains  MEDIUMTEXT NOT NULL,
	updated_at            BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
