-- audit_settings stores global retention policy and chain pruning anchor.
-- Row id=1 is locked FOR UPDATE during audit writes and pruning so the SHA-256
-- prev_hash -> event_hash chain stays strictly linear across all daemons.
CREATE TABLE IF NOT EXISTS audit_settings (
	id                 TINYINT NOT NULL DEFAULT 1,
	retention_days     INT NOT NULL DEFAULT 365,
	pruned_through_id  BIGINT NOT NULL DEFAULT 0,
	pruned_anchor_hash CHAR(64) CHARACTER SET ascii NOT NULL DEFAULT '',
	updated_at         BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT IGNORE INTO audit_settings (id) VALUES (1);

-- audit_events stores correlated, tamper-evident admin, mailbox access, CLI,
-- MCP, and protocol audit entries backed by a SHA-256 hash chain.
CREATE TABLE IF NOT EXISTS audit_events (
	id              BIGINT NOT NULL AUTO_INCREMENT,
	occurred_at     BIGINT NOT NULL,
	source          VARCHAR(32) CHARACTER SET ascii NOT NULL,
	category        VARCHAR(32) CHARACTER SET ascii NOT NULL,
	action          VARCHAR(64) CHARACTER SET ascii NOT NULL,
	outcome         VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'success',
	actor           VARCHAR(255) NOT NULL DEFAULT '',
	actor_user_id   BIGINT NOT NULL DEFAULT 0,
	actor_type      VARCHAR(24) CHARACTER SET ascii NOT NULL DEFAULT 'admin',
	auth_method     VARCHAR(32) CHARACTER SET ascii NOT NULL DEFAULT '',
	auth_token_id   BIGINT NOT NULL DEFAULT 0,
	auth_token_name VARCHAR(128) NOT NULL DEFAULT '',
	session_id      VARCHAR(64) CHARACTER SET ascii NOT NULL DEFAULT '',
	correlation_id  VARCHAR(64) CHARACTER SET ascii NOT NULL DEFAULT '',
	remote_ip       VARCHAR(64) CHARACTER SET ascii NOT NULL DEFAULT '',
	target_type     VARCHAR(32) CHARACTER SET ascii NOT NULL DEFAULT '',
	target          VARCHAR(255) NOT NULL DEFAULT '',
	org_id          BIGINT NOT NULL DEFAULT 0,
	domain_id       BIGINT NOT NULL DEFAULT 0,
	details_json    TEXT NOT NULL,
	prev_hash       CHAR(64) CHARACTER SET ascii NOT NULL,
	event_hash      CHAR(64) CHARACTER SET ascii NOT NULL,
	PRIMARY KEY (id),
	INDEX idx_audit_time (occurred_at, id),
	INDEX idx_audit_source (source, occurred_at),
	INDEX idx_audit_actor (actor, occurred_at),
	INDEX idx_audit_cat_act (category, action, occurred_at),
	INDEX idx_audit_target (target, occurred_at),
	INDEX idx_audit_scope (org_id, domain_id, occurred_at),
	INDEX idx_audit_token (auth_token_id, occurred_at),
	INDEX idx_audit_session (session_id, occurred_at),
	INDEX idx_audit_corr (correlation_id, id),
	INDEX idx_audit_ip (remote_ip, occurred_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
