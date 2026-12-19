-- Central HTML signature templates with dynamic GAL placeholders,
-- date-windowed campaign banners, and queued Mail Merge jobs.

CREATE TABLE IF NOT EXISTS central_signature_templates (
	id               BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	name             VARCHAR(128) NOT NULL,
	scope_type       VARCHAR(16) NOT NULL DEFAULT 'global',
	scope_id         BIGINT UNSIGNED NOT NULL DEFAULT 0,
	priority         INT NOT NULL DEFAULT 100,
	enabled          TINYINT(1) NOT NULL DEFAULT 1,
	direction        VARCHAR(16) NOT NULL DEFAULT 'all',
	departments_json TEXT NOT NULL,
	groups_json      TEXT NOT NULL,
	senders_json     TEXT NOT NULL,
	html_template    MEDIUMTEXT NOT NULL,
	text_template    MEDIUMTEXT NOT NULL,
	suppress_personal TINYINT(1) NOT NULL DEFAULT 0,
	fallback_action  VARCHAR(16) NOT NULL DEFAULT 'ignore',
	created_at       BIGINT NOT NULL DEFAULT 0,
	updated_at       BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id),
	KEY idx_csig_scope_enabled (scope_type, scope_id, enabled, priority)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS campaign_banners (
	id               BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	name             VARCHAR(128) NOT NULL,
	scope_type       VARCHAR(16) NOT NULL DEFAULT 'global',
	scope_id         BIGINT UNSIGNED NOT NULL DEFAULT 0,
	priority         INT NOT NULL DEFAULT 100,
	enabled          TINYINT(1) NOT NULL DEFAULT 1,
	direction        VARCHAR(16) NOT NULL DEFAULT 'external',
	position         VARCHAR(24) NOT NULL DEFAULT 'below_signature',
	starts_at        BIGINT NOT NULL DEFAULT 0,
	ends_at          BIGINT NOT NULL DEFAULT 0,
	departments_json TEXT NOT NULL,
	groups_json      TEXT NOT NULL,
	senders_json     TEXT NOT NULL,
	html_template    MEDIUMTEXT NOT NULL,
	text_template    MEDIUMTEXT NOT NULL,
	link_url         VARCHAR(1024) NOT NULL DEFAULT '',
	image_url        VARCHAR(1024) NOT NULL DEFAULT '',
	alt_text         VARCHAR(255) NOT NULL DEFAULT '',
	fallback_action  VARCHAR(16) NOT NULL DEFAULT 'ignore',
	created_at       BIGINT NOT NULL DEFAULT 0,
	updated_at       BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id),
	KEY idx_cbanner_scope_window (scope_type, scope_id, enabled, starts_at, ends_at, priority)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS mail_merge_settings (
	id                     TINYINT UNSIGNED NOT NULL,
	enabled                TINYINT(1) NOT NULL DEFAULT 1,
	max_recipients_per_job INT UNSIGNED NOT NULL DEFAULT 500,
	max_jobs_per_day       INT UNSIGNED NOT NULL DEFAULT 20,
	send_delay_ms          INT UNSIGNED NOT NULL DEFAULT 250,
	allow_external         TINYINT(1) NOT NULL DEFAULT 1,
	updated_at             BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS mail_merge_jobs (
	id               VARCHAR(64) NOT NULL,
	user_id          INT UNSIGNED NOT NULL,
	user_email       VARCHAR(255) NOT NULL,
	from_addr        VARCHAR(255) NOT NULL,
	mailbox_path     VARCHAR(512) NOT NULL,
	source_type      VARCHAR(16) NOT NULL,
	source_label     VARCHAR(255) NOT NULL DEFAULT '',
	subject_template VARCHAR(512) NOT NULL,
	body_template    MEDIUMTEXT NOT NULL,
	is_html          TINYINT(1) NOT NULL DEFAULT 1,
	save_sent_copy   TINYINT(1) NOT NULL DEFAULT 1,
	status           VARCHAR(16) NOT NULL DEFAULT 'queued',
	total_count      INT UNSIGNED NOT NULL DEFAULT 0,
	sent_count       INT UNSIGNED NOT NULL DEFAULT 0,
	failed_count     INT UNSIGNED NOT NULL DEFAULT 0,
	skipped_count    INT UNSIGNED NOT NULL DEFAULT 0,
	last_error       TEXT NOT NULL,
	created_at       BIGINT NOT NULL DEFAULT 0,
	started_at       BIGINT NOT NULL DEFAULT 0,
	completed_at     BIGINT NOT NULL DEFAULT 0,
	updated_at       BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id),
	KEY idx_mmj_user_created (user_id, created_at),
	KEY idx_mmj_status_created (status, created_at),
	CONSTRAINT fk_mmj_user FOREIGN KEY (user_id)
		REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS mail_merge_recipients (
	id               BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	job_id           VARCHAR(64) NOT NULL,
	row_index        INT UNSIGNED NOT NULL,
	recipient_email  VARCHAR(255) NOT NULL,
	vars_json        MEDIUMTEXT NOT NULL,
	status           VARCHAR(16) NOT NULL DEFAULT 'pending',
	claimed_by       VARCHAR(128) NOT NULL DEFAULT '',
	claimed_at       BIGINT NOT NULL DEFAULT 0,
	rendered_subject VARCHAR(512) NOT NULL DEFAULT '',
	error_msg        VARCHAR(512) NOT NULL DEFAULT '',
	sent_at          BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id),
	KEY idx_mmr_status_id (status, id),
	KEY idx_mmr_job_status (job_id, status),
	CONSTRAINT fk_mmr_job FOREIGN KEY (job_id)
		REFERENCES mail_merge_jobs(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
