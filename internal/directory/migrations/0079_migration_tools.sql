-- 0079_migration_tools.sql
-- Migration and bulk operations support: global upload/concurrency/batch limits
-- and persistent async migration job state with wrapped temporary source secrets.

CREATE TABLE IF NOT EXISTS migration_settings (
	id                  INT NOT NULL PRIMARY KEY,
	max_upload_bytes    BIGINT NOT NULL DEFAULT 536870912,
	max_concurrent_jobs INT NOT NULL DEFAULT 2,
	imap_batch_size     INT NOT NULL DEFAULT 50,
	updated_at          BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS migration_jobs (
	id              INT UNSIGNED NOT NULL AUTO_INCREMENT,
	kind            VARCHAR(32) CHARACTER SET ascii NOT NULL,
	status          VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'pending',
	domain_id       BIGINT NOT NULL DEFAULT 0,
	target_email    VARCHAR(320) CHARACTER SET ascii NOT NULL DEFAULT '',
	source_host     VARCHAR(255) CHARACTER SET ascii NOT NULL DEFAULT '',
	source_port     INT NOT NULL DEFAULT 0,
	source_tls      VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT '',
	source_verify   TINYINT(1) NOT NULL DEFAULT 1,
	source_user     VARCHAR(320) NOT NULL DEFAULT '',
	source_pass_enc VARCHAR(1024) NOT NULL DEFAULT '',
	source_path     VARCHAR(1024) NOT NULL DEFAULT '',
	options_json    TEXT,
	total_items     BIGINT NOT NULL DEFAULT 0,
	copied_items    BIGINT NOT NULL DEFAULT 0,
	skipped_items   BIGINT NOT NULL DEFAULT 0,
	failed_items    BIGINT NOT NULL DEFAULT 0,
	folders_total   INT NOT NULL DEFAULT 0,
	folders_done    INT NOT NULL DEFAULT 0,
	current_folder  VARCHAR(255) NOT NULL DEFAULT '',
	error_summary   VARCHAR(1024) NOT NULL DEFAULT '',
	created_by      VARCHAR(320) CHARACTER SET ascii NOT NULL DEFAULT '',
	created_at      BIGINT NOT NULL,
	updated_at      BIGINT NOT NULL,
	started_at      BIGINT NOT NULL DEFAULT 0,
	finished_at     BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id),
	KEY idx_mig_status_created (status, created_at),
	KEY idx_mig_domain (domain_id, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
