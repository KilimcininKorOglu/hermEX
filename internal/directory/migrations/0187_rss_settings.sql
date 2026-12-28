-- Global policy row controlling Webmail RSS/Atom feed folders and SSRF-guarded server fetching.

CREATE TABLE IF NOT EXISTS rss_settings (
	id                  TINYINT UNSIGNED NOT NULL,
	enabled             TINYINT(1) NOT NULL DEFAULT 1,
	allow_internal_http TINYINT(1) NOT NULL DEFAULT 0,
	http_timeout_sec    INT UNSIGNED NOT NULL DEFAULT 10,
	min_refresh_sec     INT UNSIGNED NOT NULL DEFAULT 300,
	default_refresh_sec INT UNSIGNED NOT NULL DEFAULT 3600,
	max_feed_bytes      INT UNSIGNED NOT NULL DEFAULT 5242880,
	max_feeds_per_user  INT UNSIGNED NOT NULL DEFAULT 20,
	max_items_per_feed  INT UNSIGNED NOT NULL DEFAULT 50,
	updated_at          BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
