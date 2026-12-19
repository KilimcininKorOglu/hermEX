-- Recurring scheduled emails policy, user rules, and run history with
-- optional fail-closed draft approval before delivery.

CREATE TABLE IF NOT EXISTS recurring_mail_settings (
	id                               TINYINT UNSIGNED NOT NULL,
	enabled                          TINYINT(1) NOT NULL DEFAULT 1,
	max_rules_per_user               INT UNSIGNED NOT NULL DEFAULT 50,
	min_interval_minutes             INT UNSIGNED NOT NULL DEFAULT 15,
	max_recipients_per_rule          INT UNSIGNED NOT NULL DEFAULT 100,
	allow_external                   TINYINT(1) NOT NULL DEFAULT 1,
	default_approval_timeout_minutes INT UNSIGNED NOT NULL DEFAULT 1440,
	updated_at                       BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS recurring_mail_rules (
	id                       VARCHAR(64) NOT NULL,
	user_id                  INT UNSIGNED NOT NULL,
	user_email               VARCHAR(255) NOT NULL,
	from_addr                VARCHAR(255) NOT NULL,
	mailbox_path             VARCHAR(512) NOT NULL,
	name                     VARCHAR(160) NOT NULL,
	to_json                  TEXT NOT NULL,
	cc_json                  TEXT NOT NULL,
	bcc_json                 TEXT NOT NULL,
	subject_template         VARCHAR(512) NOT NULL,
	body_template            MEDIUMTEXT NOT NULL,
	is_html                  TINYINT(1) NOT NULL DEFAULT 1,
	save_sent_copy           TINYINT(1) NOT NULL DEFAULT 1,
	schedule_kind            VARCHAR(16) NOT NULL,
	cron_expr                VARCHAR(128) NOT NULL,
	timezone                 VARCHAR(64) NOT NULL DEFAULT 'UTC',
	starts_at                BIGINT NOT NULL DEFAULT 0,
	ends_at                  BIGINT NOT NULL DEFAULT 0,
	max_occurrences          INT UNSIGNED NOT NULL DEFAULT 0,
	occurrence_count         INT UNSIGNED NOT NULL DEFAULT 0,
	require_approval         TINYINT(1) NOT NULL DEFAULT 0,
	approval_lead_minutes    INT UNSIGNED NOT NULL DEFAULT 0,
	approval_timeout_minutes INT UNSIGNED NOT NULL DEFAULT 1440,
	status                   VARCHAR(16) NOT NULL DEFAULT 'active',
	next_run_at              BIGINT NOT NULL DEFAULT 0,
	next_trigger_at          BIGINT NOT NULL DEFAULT 0,
	last_run_at              BIGINT NOT NULL DEFAULT 0,
	last_status              VARCHAR(24) NOT NULL DEFAULT '',
	last_error               VARCHAR(512) NOT NULL DEFAULT '',
	claimed_by               VARCHAR(128) NOT NULL DEFAULT '',
	claimed_at               BIGINT NOT NULL DEFAULT 0,
	created_at               BIGINT NOT NULL DEFAULT 0,
	updated_at               BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id),
	KEY idx_rmr_user_status_next (user_id, status, next_run_at),
	KEY idx_rmr_status_trigger (status, next_trigger_at),
	CONSTRAINT fk_rmr_user FOREIGN KEY (user_id)
		REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS recurring_mail_runs (
	id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	rule_id             VARCHAR(64) NOT NULL,
	user_id             INT UNSIGNED NOT NULL,
	user_email          VARCHAR(255) NOT NULL,
	run_number          INT UNSIGNED NOT NULL,
	scheduled_for       BIGINT NOT NULL DEFAULT 0,
	status              VARCHAR(24) NOT NULL DEFAULT 'awaiting_approval',
	draft_uid           INT UNSIGNED NOT NULL DEFAULT 0,
	rendered_subject    VARCHAR(512) NOT NULL DEFAULT '',
	rendered_body       MEDIUMTEXT NOT NULL,
	approval_expires_at BIGINT NOT NULL DEFAULT 0,
	executed_at         BIGINT NOT NULL DEFAULT 0,
	error_msg           VARCHAR(512) NOT NULL DEFAULT '',
	created_at          BIGINT NOT NULL DEFAULT 0,
	updated_at          BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id),
	KEY idx_rmrun_rule_created (rule_id, created_at),
	KEY idx_rmrun_user_status_exp (user_id, status, approval_expires_at),
	KEY idx_rmrun_status_exp (status, approval_expires_at),
	CONSTRAINT fk_rmrun_rule FOREIGN KEY (rule_id)
		REFERENCES recurring_mail_rules(id) ON DELETE CASCADE,
	CONSTRAINT fk_rmrun_user FOREIGN KEY (user_id)
		REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
