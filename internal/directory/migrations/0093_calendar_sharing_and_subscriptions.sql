CREATE TABLE IF NOT EXISTS calendar_sharing_settings (
	id                              TINYINT UNSIGNED NOT NULL PRIMARY KEY DEFAULT 1,
	subscriptions_enabled           TINYINT(1) NOT NULL DEFAULT 1,
	subscription_min_refresh_sec    INT NOT NULL DEFAULT 300,
	subscription_default_refresh_sec INT NOT NULL DEFAULT 3600,
	subscription_max_bytes          INT NOT NULL DEFAULT 5242880,
	subscription_max_per_user       INT NOT NULL DEFAULT 10,
	subscription_allow_internal     TINYINT(1) NOT NULL DEFAULT 0,
	public_sharing_enabled          TINYINT(1) NOT NULL DEFAULT 1,
	public_max_detail_level         VARCHAR(16) NOT NULL DEFAULT 'full',
	public_max_links_per_user       INT NOT NULL DEFAULT 10,
	updated_at                      BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS calendar_subscriptions (
	id                   BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
	user_id              INT UNSIGNED NOT NULL,
	name                 VARCHAR(255) NOT NULL,
	url                  VARCHAR(2048) NOT NULL,
	color                VARCHAR(32) NOT NULL DEFAULT '#3b82f6',
	enabled              TINYINT(1) NOT NULL DEFAULT 1,
	refresh_interval_sec INT NOT NULL DEFAULT 3600,
	etag                 VARCHAR(512) NOT NULL DEFAULT '',
	last_modified        VARCHAR(128) NOT NULL DEFAULT '',
	last_sync_at         BIGINT NOT NULL DEFAULT 0,
	next_sync_at         BIGINT NOT NULL DEFAULT 0,
	last_status          VARCHAR(32) NOT NULL DEFAULT 'pending',
	last_error           VARCHAR(1024) NOT NULL DEFAULT '',
	event_count          INT NOT NULL DEFAULT 0,
	cached_ics           LONGBLOB NULL,
	created_at           BIGINT NOT NULL DEFAULT 0,
	updated_at           BIGINT NOT NULL DEFAULT 0,
	INDEX idx_cal_sub_user (user_id, id),
	INDEX idx_cal_sub_due (enabled, next_sync_at),
	CONSTRAINT fk_cal_sub_user FOREIGN KEY (user_id)
		REFERENCES users (id) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS calendar_public_links (
	id               BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
	user_id          INT UNSIGNED NOT NULL,
	calendar_id      VARCHAR(128) NOT NULL DEFAULT '',
	label            VARCHAR(255) NOT NULL DEFAULT '',
	token            VARCHAR(128) NOT NULL,
	detail_level     VARCHAR(16) NOT NULL DEFAULT 'limited',
	enabled          TINYINT(1) NOT NULL DEFAULT 1,
	expires_at       BIGINT NOT NULL DEFAULT 0,
	last_accessed_at BIGINT NOT NULL DEFAULT 0,
	access_count     BIGINT NOT NULL DEFAULT 0,
	created_at       BIGINT NOT NULL DEFAULT 0,
	updated_at       BIGINT NOT NULL DEFAULT 0,
	UNIQUE KEY uk_cal_pub_token (token),
	INDEX idx_cal_pub_user (user_id, id),
	CONSTRAINT fk_cal_pub_user FOREIGN KEY (user_id)
		REFERENCES users (id) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
