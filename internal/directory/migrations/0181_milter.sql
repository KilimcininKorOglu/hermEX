-- 0181_milter.sql
-- Sendmail/Postfix Milter v6 server policy and external Milter client filters.

CREATE TABLE IF NOT EXISTS milter_server_settings (
	id                  INT NOT NULL PRIMARY KEY,
	enabled             TINYINT(1) NOT NULL DEFAULT 0,
	allowed_cidrs_json  TEXT NOT NULL,
	run_antispam        TINYINT(1) NOT NULL DEFAULT 1,
	run_antivirus       TINYINT(1) NOT NULL DEFAULT 1,
	run_dlp             TINYINT(1) NOT NULL DEFAULT 1,
	run_antibec         TINYINT(1) NOT NULL DEFAULT 1,
	run_transport_rules TINYINT(1) NOT NULL DEFAULT 1,
	updated_at          BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT IGNORE INTO milter_server_settings
	(id, enabled, allowed_cidrs_json, run_antispam, run_antivirus, run_dlp, run_antibec, run_transport_rules, updated_at)
VALUES
	(1, 0, '[]', 1, 1, 1, 1, 1, 0);

CREATE TABLE IF NOT EXISTS milter_filters (
	id                   BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
	name                 VARCHAR(64) NOT NULL,
	network              VARCHAR(16) NOT NULL,
	address              VARCHAR(255) NOT NULL,
	priority             INT NOT NULL DEFAULT 100,
	timeout_ms           INT NOT NULL DEFAULT 5000,
	fail_mode            VARCHAR(16) NOT NULL DEFAULT 'open',
	apply_inbound        TINYINT(1) NOT NULL DEFAULT 1,
	apply_submission     TINYINT(1) NOT NULL DEFAULT 0,
	enabled              TINYINT(1) NOT NULL DEFAULT 1,
	allowed_actions_json TEXT NOT NULL,
	notes                VARCHAR(255) NOT NULL DEFAULT '',
	created_at           BIGINT NOT NULL DEFAULT 0,
	updated_at           BIGINT NOT NULL DEFAULT 0,
	UNIQUE KEY uq_milter_filter_name (name),
	KEY idx_milter_filter_prio (enabled, priority, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
