-- Zero-Hour Auto Purge (ZAP) settings, job history, and per-message remediation items.

CREATE TABLE IF NOT EXISTS zap_settings (
	id                    TINYINT UNSIGNED NOT NULL,
	enabled               TINYINT(1) NOT NULL DEFAULT 1,
	auto_clamav_enabled   TINYINT(1) NOT NULL DEFAULT 1,
	default_action        VARCHAR(24) CHARACTER SET ascii NOT NULL DEFAULT 'quarantine',
	lookback_hours        INT NOT NULL DEFAULT 48,
	poll_interval_seconds INT NOT NULL DEFAULT 300,
	last_clamav_version   VARCHAR(255) NOT NULL DEFAULT '',
	last_clamav_scan_at   BIGINT NOT NULL DEFAULT 0,
	updated_at            BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT IGNORE INTO zap_settings (id, enabled, auto_clamav_enabled, default_action, lookback_hours, poll_interval_seconds, last_clamav_version, last_clamav_scan_at, updated_at)
VALUES (1, 1, 1, 'quarantine', 48, 300, '', 0, 0);

CREATE TABLE IF NOT EXISTS zap_jobs (
	id                 BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	trigger_type       VARCHAR(32) CHARACTER SET ascii NOT NULL,
	source_report_id   BIGINT UNSIGNED NOT NULL DEFAULT 0,
	action             VARCHAR(24) CHARACTER SET ascii NOT NULL,
	dry_run            TINYINT(1) NOT NULL DEFAULT 0,
	scope_type         VARCHAR(24) CHARACTER SET ascii NOT NULL,
	scope_domain_id    BIGINT UNSIGNED NOT NULL DEFAULT 0,
	scope_org_id       BIGINT UNSIGNED NOT NULL DEFAULT 0,
	scope_mailbox      VARCHAR(320) NOT NULL DEFAULT '',
	criteria_json      TEXT NOT NULL,
	reason             VARCHAR(512) NOT NULL DEFAULT '',
	status             VARCHAR(24) CHARACTER SET ascii NOT NULL DEFAULT 'running',
	requested_by       VARCHAR(320) NOT NULL DEFAULT '',
	mailboxes_scanned  INT NOT NULL DEFAULT 0,
	messages_scanned   INT NOT NULL DEFAULT 0,
	messages_matched   INT NOT NULL DEFAULT 0,
	messages_purged    INT NOT NULL DEFAULT 0,
	messages_failed    INT NOT NULL DEFAULT 0,
	rolled_back_count  INT NOT NULL DEFAULT 0,
	error_text         VARCHAR(1024) NOT NULL DEFAULT '',
	started_at         BIGINT NOT NULL,
	finished_at        BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id),
	KEY idx_zap_jobs_started (started_at, id),
	KEY idx_zap_jobs_scope_dom (scope_domain_id, id),
	KEY idx_zap_jobs_scope_org (scope_org_id, id),
	KEY idx_zap_jobs_report (source_report_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS zap_job_items (
	id               BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	job_id           BIGINT UNSIGNED NOT NULL,
	mailbox          VARCHAR(320) NOT NULL,
	domain_id        BIGINT UNSIGNED NOT NULL DEFAULT 0,
	node_id          INT NOT NULL DEFAULT 0,
	orig_folder_id   BIGINT NOT NULL DEFAULT 0,
	orig_folder_path VARCHAR(255) NOT NULL DEFAULT '',
	message_id       BIGINT NOT NULL DEFAULT 0,
	new_message_id   BIGINT NOT NULL DEFAULT 0,
	quarantine_id    BIGINT UNSIGNED NOT NULL DEFAULT 0,
	internet_msg_id  VARCHAR(512) NOT NULL DEFAULT '',
	sender           VARCHAR(320) NOT NULL DEFAULT '',
	subject          VARCHAR(255) NOT NULL DEFAULT '',
	match_reason     VARCHAR(255) NOT NULL DEFAULT '',
	action_taken     VARCHAR(24) CHARACTER SET ascii NOT NULL DEFAULT '',
	status           VARCHAR(24) CHARACTER SET ascii NOT NULL DEFAULT 'matched',
	error_text       VARCHAR(512) NOT NULL DEFAULT '',
	processed_at     BIGINT NOT NULL,
	rolled_back_at   BIGINT NOT NULL DEFAULT 0,
	rolled_back_by   VARCHAR(320) NOT NULL DEFAULT '',
	PRIMARY KEY (id),
	KEY idx_zap_items_job (job_id, id),
	KEY idx_zap_items_dom (domain_id, id),
	CONSTRAINT fk_zap_items_job FOREIGN KEY (job_id)
		REFERENCES zap_jobs (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
