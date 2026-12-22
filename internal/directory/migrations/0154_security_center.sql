CREATE TABLE IF NOT EXISTS security_center_settings (
	id                        TINYINT NOT NULL PRIMARY KEY,
	enabled                   TINYINT(1) NOT NULL DEFAULT 1,
	geoip_mmdb_path           VARCHAR(512) NOT NULL DEFAULT '',
	alert_email_enabled       TINYINT(1) NOT NULL DEFAULT 1,
	suspicious_fail_threshold INT NOT NULL DEFAULT 3,
	suspicious_window_min     INT NOT NULL DEFAULT 15,
	retention_days            INT NOT NULL DEFAULT 90,
	dedup_window_sec          INT NOT NULL DEFAULT 60,
	updated_at                BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT IGNORE INTO security_center_settings (
	id, enabled, geoip_mmdb_path, alert_email_enabled,
	suspicious_fail_threshold, suspicious_window_min, retention_days, dedup_window_sec, updated_at
) VALUES (
	1, 1, '', 1,
	3, 15, 90, 60, 0
);

CREATE TABLE IF NOT EXISTS user_security_prefs (
	user_id      INT UNSIGNED NOT NULL PRIMARY KEY,
	email_alerts TINYINT(1) NOT NULL DEFAULT 1,
	updated_at   BIGINT NOT NULL DEFAULT 0,
	CONSTRAINT fk_user_security_prefs_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS login_history (
	id                BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
	user_id           INT UNSIGNED NULL,
	email             VARCHAR(255) NOT NULL,
	protocol          VARCHAR(24) NOT NULL,
	auth_method       VARCHAR(32) NOT NULL DEFAULT 'password',
	outcome           VARCHAR(16) NOT NULL,
	client_ip         VARCHAR(64) NOT NULL DEFAULT '',
	ip_prefix         VARCHAR(64) NOT NULL DEFAULT '',
	location_label    VARCHAR(160) NOT NULL DEFAULT '',
	country_code      VARCHAR(8) NOT NULL DEFAULT '',
	user_agent        VARCHAR(512) NOT NULL DEFAULT '',
	device_label      VARCHAR(128) NOT NULL DEFAULT '',
	device_fp         CHAR(64) NOT NULL DEFAULT '',
	is_new_device     TINYINT(1) NOT NULL DEFAULT 0,
	is_suspicious     TINYINT(1) NOT NULL DEFAULT 0,
	alert_reason      VARCHAR(64) NOT NULL DEFAULT '',
	alert_dismissed   TINYINT(1) NOT NULL DEFAULT 0,
	alert_notified_at BIGINT NOT NULL DEFAULT 0,
	created_at        BIGINT NOT NULL,
	KEY idx_login_history_email_time (email, created_at, id),
	KEY idx_login_history_email_fp (email, outcome, device_fp),
	KEY idx_login_history_alert (email, is_new_device, is_suspicious, alert_dismissed),
	KEY idx_login_history_notify (alert_notified_at, is_new_device, is_suspicious, id),
	KEY idx_login_history_created (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
