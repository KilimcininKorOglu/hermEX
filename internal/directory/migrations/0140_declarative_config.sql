-- 0140_declarative_config.sql
-- Adds declarative Config-as-Code (GitOps) baseline snapshot storage and
-- plan/apply run audit history.

CREATE TABLE IF NOT EXISTS declarative_config_baselines (
	id               TINYINT NOT NULL PRIMARY KEY DEFAULT 1,
	format           VARCHAR(16) NOT NULL DEFAULT 'yaml',
	content_text     LONGTEXT NOT NULL,
	sha256           CHAR(64) NOT NULL,
	prune_default    TINYINT(1) NOT NULL DEFAULT 0,
	last_drift_count INT NOT NULL DEFAULT 0,
	last_checked_at  BIGINT NOT NULL DEFAULT 0,
	updated_by       VARCHAR(191) NOT NULL DEFAULT '',
	updated_at       BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS declarative_config_runs (
	id              BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
	action          VARCHAR(16) NOT NULL,
	trigger_type    VARCHAR(16) NOT NULL,
	actor           VARCHAR(191) NOT NULL DEFAULT '',
	format          VARCHAR(16) NOT NULL DEFAULT 'yaml',
	manifest_sha256 CHAR(64) NOT NULL DEFAULT '',
	prune           TINYINT(1) NOT NULL DEFAULT 0,
	dry_run         TINYINT(1) NOT NULL DEFAULT 0,
	creates         INT NOT NULL DEFAULT 0,
	updates         INT NOT NULL DEFAULT 0,
	deletes         INT NOT NULL DEFAULT 0,
	unmanaged       INT NOT NULL DEFAULT 0,
	errors          INT NOT NULL DEFAULT 0,
	status          VARCHAR(16) NOT NULL,
	summary         VARCHAR(512) NOT NULL DEFAULT '',
	diff_json       LONGTEXT NOT NULL,
	started_at      BIGINT NOT NULL,
	finished_at     BIGINT NOT NULL,
	KEY idx_decl_cfg_runs_started (started_at),
	KEY idx_decl_cfg_runs_action (action, started_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
