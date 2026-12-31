-- 0197_sqlite_maintenance.sql
-- Scheduled objectstore SQLite integrity_check, FTS5 verification, and WAL maintenance.

CREATE TABLE IF NOT EXISTS sqlite_maintenance_settings (
	id                  TINYINT UNSIGNED NOT NULL,
	enabled             TINYINT(1) NOT NULL DEFAULT 0,
	interval_minutes    INT NOT NULL DEFAULT 360,
	wal_checkpoint_mode VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'passive',
	auto_repair         TINYINT(1) NOT NULL DEFAULT 0,
	auto_rebuild_fts    TINYINT(1) NOT NULL DEFAULT 0,
	fts_optimize        TINYINT(1) NOT NULL DEFAULT 0,
	check_content_files TINYINT(1) NOT NULL DEFAULT 1,
	retention_days      INT NOT NULL DEFAULT 30,
	updated_at          BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS sqlite_maintenance_runs (
	id                    INT UNSIGNED NOT NULL AUTO_INCREMENT,
	node_id               INT NOT NULL DEFAULT 0,
	trigger_kind          VARCHAR(16) CHARACTER SET ascii NOT NULL,
	status                VARCHAR(16) CHARACTER SET ascii NOT NULL,
	target_email          VARCHAR(320) NOT NULL DEFAULT '',
	mailboxes_checked     INT NOT NULL DEFAULT 0,
	mailboxes_healthy     INT NOT NULL DEFAULT 0,
	mailboxes_with_issues INT NOT NULL DEFAULT 0,
	mailboxes_busy        INT NOT NULL DEFAULT 0,
	mailboxes_repaired    INT NOT NULL DEFAULT 0,
	fts_checked           INT NOT NULL DEFAULT 0,
	fts_corrupt           INT NOT NULL DEFAULT 0,
	fts_rebuilt           INT NOT NULL DEFAULT 0,
	wal_checkpoints       INT NOT NULL DEFAULT 0,
	wal_bytes_before      BIGINT NOT NULL DEFAULT 0,
	wal_bytes_after       BIGINT NOT NULL DEFAULT 0,
	findings_json         MEDIUMTEXT NOT NULL,
	error_message         VARCHAR(1024) NOT NULL DEFAULT '',
	actor                 VARCHAR(320) CHARACTER SET ascii NOT NULL DEFAULT '',
	started_at            BIGINT NOT NULL,
	finished_at           BIGINT NOT NULL,
	PRIMARY KEY (id),
	KEY idx_sqlite_maint_node_finished (node_id, finished_at),
	KEY idx_sqlite_maint_status_finished (status, finished_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
