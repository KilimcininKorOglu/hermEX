-- 0196_migration_verifications.sql
-- Persistent Shadow Parity verification reports comparing source mailboxes
-- (IMAP, Microsoft Graph, Google Workspace, PST) against target hermEX stores.

CREATE TABLE IF NOT EXISTS migration_verifications (
	id                   INT UNSIGNED NOT NULL AUTO_INCREMENT,
	domain_id            BIGINT NOT NULL DEFAULT 0,
	job_id               BIGINT NOT NULL DEFAULT 0,
	endpoint_id          BIGINT NOT NULL DEFAULT 0,
	source_kind          VARCHAR(32) CHARACTER SET ascii NOT NULL,
	source_ref           VARCHAR(512) NOT NULL DEFAULT '',
	target_email         VARCHAR(320) NOT NULL,
	status               VARCHAR(16) CHARACTER SET ascii NOT NULL,
	passed               TINYINT(1) NOT NULL DEFAULT 0,
	deep_mode            TINYINT(1) NOT NULL DEFAULT 0,
	size_tolerance_bytes BIGINT NOT NULL DEFAULT 0,
	size_tolerance_pct   DOUBLE NOT NULL DEFAULT 0,
	folders_matched      INT NOT NULL DEFAULT 0,
	folders_missing      INT NOT NULL DEFAULT 0,
	folders_extra        INT NOT NULL DEFAULT 0,
	messages_matched     INT NOT NULL DEFAULT 0,
	messages_missing     INT NOT NULL DEFAULT 0,
	messages_extra       INT NOT NULL DEFAULT 0,
	hash_mismatches      INT NOT NULL DEFAULT 0,
	size_mismatches      INT NOT NULL DEFAULT 0,
	source_bytes         BIGINT NOT NULL DEFAULT 0,
	target_bytes         BIGINT NOT NULL DEFAULT 0,
	report_json          MEDIUMTEXT NOT NULL,
	error_message        VARCHAR(1024) NOT NULL DEFAULT '',
	actor                VARCHAR(320) CHARACTER SET ascii NOT NULL DEFAULT '',
	started_at           BIGINT NOT NULL,
	finished_at          BIGINT NOT NULL,
	PRIMARY KEY (id),
	KEY idx_mig_verify_domain (domain_id, finished_at),
	KEY idx_mig_verify_target (target_email, finished_at),
	KEY idx_mig_verify_job (job_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
