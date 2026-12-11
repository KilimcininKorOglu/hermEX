-- 0105_cluster_ha_undosend_replication.sql
-- Health-aware cluster routing settings and node health state, MariaDB-backed
-- multi-pod durable Undo Send queue, and Exchange-DAG-like application-level
-- mail store replication policies, copies, and failover audit log.

CREATE TABLE IF NOT EXISTS cluster_ha_settings (
	id                        TINYINT UNSIGNED NOT NULL PRIMARY KEY,
	probe_interval_seconds    INT NOT NULL DEFAULT 10,
	probe_timeout_ms          INT NOT NULL DEFAULT 2500,
	failure_threshold         INT NOT NULL DEFAULT 3,
	recovery_cooldown_seconds INT NOT NULL DEFAULT 30,
	half_open_max_probes      INT NOT NULL DEFAULT 2,
	auto_failover_enabled     TINYINT(1) NOT NULL DEFAULT 0,
	max_failover_lag_seconds  INT NOT NULL DEFAULT 60,
	auto_rebalance_enabled    TINYINT(1) NOT NULL DEFAULT 0,
	rebalance_threshold_pct   INT NOT NULL DEFAULT 20,
	rebalance_cooldown_seconds INT NOT NULL DEFAULT 3600,
	rebalance_max_concurrent  INT NOT NULL DEFAULT 2,
	last_rebalance_at         BIGINT NOT NULL DEFAULT 0,
	updated_at                BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT IGNORE INTO cluster_ha_settings (
	id, probe_interval_seconds, probe_timeout_ms, failure_threshold,
	recovery_cooldown_seconds, half_open_max_probes, auto_failover_enabled,
	max_failover_lag_seconds, auto_rebalance_enabled, rebalance_threshold_pct,
	rebalance_cooldown_seconds, rebalance_max_concurrent, last_rebalance_at, updated_at
) VALUES (1, 10, 2500, 3, 30, 2, 0, 60, 0, 20, 3600, 2, 0, UNIX_TIMESTAMP());

CREATE TABLE IF NOT EXISTS cluster_node_health (
	node_id              TINYINT UNSIGNED NOT NULL PRIMARY KEY,
	state                VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'healthy',
	consecutive_failures INT NOT NULL DEFAULT 0,
	last_probe_at        BIGINT NOT NULL DEFAULT 0,
	last_ok_at           BIGINT NOT NULL DEFAULT 0,
	last_latency_ms      INT NOT NULL DEFAULT 0,
	opened_until         BIGINT NOT NULL DEFAULT 0,
	last_error           VARCHAR(512) NOT NULL DEFAULT '',
	reported_by          TINYINT UNSIGNED NOT NULL DEFAULT 0,
	updated_at           BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS undo_send_queue (
	id              VARCHAR(64) CHARACTER SET ascii NOT NULL PRIMARY KEY,
	user_email      VARCHAR(320) NOT NULL,
	mailbox_path    VARCHAR(1024) NOT NULL,
	node_id         TINYINT UNSIGNED NOT NULL DEFAULT 0,
	kind            VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'mail',
	recipients_json MEDIUMTEXT NOT NULL,
	raw_body_enc    LONGBLOB NOT NULL,
	draft_raw_enc   LONGBLOB,
	draft_id        VARCHAR(128) NOT NULL DEFAULT '',
	dlp_opts_json   TEXT,
	deliver_after   BIGINT NOT NULL,
	status          VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'pending',
	claimed_by      VARCHAR(128) CHARACTER SET ascii NOT NULL DEFAULT '',
	claimed_at      BIGINT NOT NULL DEFAULT 0,
	last_error      VARCHAR(512) NOT NULL DEFAULT '',
	created_at      BIGINT NOT NULL DEFAULT 0,
	updated_at      BIGINT NOT NULL DEFAULT 0,
	KEY idx_undo_due (status, deliver_after),
	KEY idx_undo_user (user_email, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS dag_replication_policies (
	id                     INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
	name                   VARCHAR(128) NOT NULL,
	scope_type             VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'global',
	domain_id              BIGINT NOT NULL DEFAULT 0,
	enabled                TINYINT(1) NOT NULL DEFAULT 1,
	target_nodes_json      TEXT NOT NULL,
	copy_count             INT NOT NULL DEFAULT 2,
	sync_interval_seconds  INT NOT NULL DEFAULT 30,
	include_primary        TINYINT(1) NOT NULL DEFAULT 1,
	include_archive        TINYINT(1) NOT NULL DEFAULT 1,
	include_public_folders TINYINT(1) NOT NULL DEFAULT 1,
	updated_at             BIGINT NOT NULL DEFAULT 0,
	UNIQUE KEY uq_dag_policy_scope (scope_type, domain_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS dag_store_copies (
	store_key         VARCHAR(255) CHARACTER SET ascii NOT NULL,
	node_id           TINYINT UNSIGNED NOT NULL,
	store_kind        VARCHAR(16) CHARACTER SET ascii NOT NULL,
	owner_ref         VARCHAR(320) NOT NULL,
	maildir           VARCHAR(1024) NOT NULL,
	role              VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'passive',
	copy_status       VARCHAR(24) CHARACTER SET ascii NOT NULL DEFAULT 'seeding',
	generation        BIGINT UNSIGNED NOT NULL DEFAULT 1,
	last_synced_cn    BIGINT UNSIGNED NOT NULL DEFAULT 0,
	active_cn         BIGINT UNSIGNED NOT NULL DEFAULT 0,
	last_synced_at    BIGINT NOT NULL DEFAULT 0,
	lag_seconds       INT NOT NULL DEFAULT 0,
	cid_count         INT NOT NULL DEFAULT 0,
	bytes_transferred BIGINT UNSIGNED NOT NULL DEFAULT 0,
	last_error        VARCHAR(512) NOT NULL DEFAULT '',
	updated_at        BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (store_key, node_id),
	KEY idx_dag_copies_node (node_id, role, copy_status),
	KEY idx_dag_copies_owner (store_kind, owner_ref(191))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS dag_failover_events (
	id             BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
	store_key      VARCHAR(255) CHARACTER SET ascii NOT NULL,
	store_kind     VARCHAR(16) CHARACTER SET ascii NOT NULL,
	owner_ref      VARCHAR(320) NOT NULL,
	action         VARCHAR(24) CHARACTER SET ascii NOT NULL,
	from_node      TINYINT UNSIGNED NOT NULL,
	to_node        TINYINT UNSIGNED NOT NULL,
	old_generation BIGINT UNSIGNED NOT NULL DEFAULT 0,
	new_generation BIGINT UNSIGNED NOT NULL DEFAULT 0,
	lag_seconds    INT NOT NULL DEFAULT 0,
	reason         VARCHAR(512) NOT NULL DEFAULT '',
	actor          VARCHAR(320) NOT NULL DEFAULT '',
	created_at     BIGINT NOT NULL DEFAULT 0,
	KEY idx_dag_events_store (store_key, created_at),
	KEY idx_dag_events_created (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
