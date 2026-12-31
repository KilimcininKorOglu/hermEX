-- 0199_settings_epoch.sql
-- Monotonic cross-pod configuration/settings epoch polled by all daemons.

CREATE TABLE IF NOT EXISTS settings_epoch (
	id         TINYINT NOT NULL DEFAULT 1,
	epoch      BIGINT UNSIGNED NOT NULL DEFAULT 1,
	reason     VARCHAR(255) NOT NULL DEFAULT '',
	updated_by VARCHAR(255) NOT NULL DEFAULT '',
	updated_at BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id),
	CHECK (id = 1)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT IGNORE INTO settings_epoch (id, epoch, reason, updated_by, updated_at)
VALUES (1, 1, 'initial', 'system', 0);
