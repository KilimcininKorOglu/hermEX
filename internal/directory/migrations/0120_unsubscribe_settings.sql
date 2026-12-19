-- Global policy row controlling RFC 8058 one-click unsubscribe behavior in Webmail.

CREATE TABLE IF NOT EXISTS unsubscribe_settings (
	id                   TINYINT UNSIGNED NOT NULL,
	enabled              TINYINT(1) NOT NULL DEFAULT 1,
	allow_one_click_http TINYINT(1) NOT NULL DEFAULT 1,
	allow_mailto         TINYINT(1) NOT NULL DEFAULT 1,
	require_dkim         TINYINT(1) NOT NULL DEFAULT 1,
	http_timeout_sec     INT UNSIGNED NOT NULL DEFAULT 10,
	max_scan_messages    INT UNSIGNED NOT NULL DEFAULT 2000,
	allow_internal_http  TINYINT(1) NOT NULL DEFAULT 0,
	updated_at           BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
