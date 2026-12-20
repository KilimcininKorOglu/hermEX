-- 0138_pod_drain_maintenance.sql
-- Adds persisted pod drain/maintenance state columns on servers and an audit/progress
-- history table for controlled pod drains.

ALTER TABLE servers
	ADD COLUMN IF NOT EXISTS drain_state      VARCHAR(16)  CHARACTER SET ascii NOT NULL DEFAULT 'active',
	ADD COLUMN IF NOT EXISTS drain_reason     VARCHAR(255) NOT NULL DEFAULT '',
	ADD COLUMN IF NOT EXISTS drain_started_at BIGINT       NOT NULL DEFAULT 0,
	ADD COLUMN IF NOT EXISTS drain_updated_at BIGINT       NOT NULL DEFAULT 0,
	ADD COLUMN IF NOT EXISTS drain_actor      VARCHAR(255) NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS cluster_pod_drains (
	id                    BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
	node_id               TINYINT UNSIGNED NOT NULL,
	status                VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'draining',
	reason                VARCHAR(255) NOT NULL DEFAULT '',
	actor                 VARCHAR(255) NOT NULL DEFAULT '',
	evacuate_mailboxes    TINYINT(1) NOT NULL DEFAULT 0,
	ignore_deferred_mail  TINYINT(1) NOT NULL DEFAULT 0,
	forced                TINYINT(1) NOT NULL DEFAULT 0,
	timeout_seconds       INT NOT NULL DEFAULT 300,
	dag_switched          INT NOT NULL DEFAULT 0,
	mailboxes_evacuated   INT NOT NULL DEFAULT 0,
	remaining_relay       INT NOT NULL DEFAULT 0,
	remaining_deferred    INT NOT NULL DEFAULT 0,
	remaining_undo_send   INT NOT NULL DEFAULT 0,
	remaining_migrations  INT NOT NULL DEFAULT 0,
	remaining_tasks       INT NOT NULL DEFAULT 0,
	remaining_dag_active  INT NOT NULL DEFAULT 0,
	last_step             VARCHAR(64) CHARACTER SET ascii NOT NULL DEFAULT 'init',
	error_message         VARCHAR(512) NOT NULL DEFAULT '',
	started_at            BIGINT NOT NULL DEFAULT 0,
	finished_at           BIGINT NOT NULL DEFAULT 0,
	resumed_at            BIGINT NOT NULL DEFAULT 0,
	KEY idx_pod_drains_node_started (node_id, started_at),
	KEY idx_pod_drains_status (status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
