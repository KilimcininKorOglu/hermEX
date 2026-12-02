-- Transport rules (mail flow rules) and their moderation approval queue.
-- Rules can be scoped globally (scope_type='global', scope_id=0), to an
-- organization (scope_type='org', scope_id=orgs.id), or to a domain
-- (scope_type='domain', scope_id=domains.id). Evaluation runs in
-- global -> org -> domain order, then priority ASC, id ASC. Idempotent.
CREATE TABLE IF NOT EXISTS transport_rules (
	id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	name            VARCHAR(128) NOT NULL,
	scope_type      VARCHAR(16) NOT NULL DEFAULT 'global',
	scope_id        BIGINT UNSIGNED NOT NULL DEFAULT 0,
	priority        INT NOT NULL DEFAULT 100,
	enabled         TINYINT(1) NOT NULL DEFAULT 1,
	direction       VARCHAR(16) NOT NULL DEFAULT 'any',
	stop_processing TINYINT(1) NOT NULL DEFAULT 0,
	conditions_json MEDIUMTEXT NOT NULL,
	exceptions_json MEDIUMTEXT NOT NULL,
	actions_json    MEDIUMTEXT NOT NULL,
	created_at      BIGINT NOT NULL,
	updated_at      BIGINT NOT NULL,
	PRIMARY KEY (id),
	KEY idx_transport_rules_scope (scope_type, scope_id, priority, id),
	KEY idx_transport_rules_active (enabled, priority, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS moderation_queue (
	id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	rule_id         BIGINT UNSIGNED NOT NULL DEFAULT 0,
	rule_name       VARCHAR(128) NOT NULL DEFAULT '',
	scope_type      VARCHAR(16) NOT NULL DEFAULT 'global',
	scope_id        BIGINT UNSIGNED NOT NULL DEFAULT 0,
	domain_id       BIGINT UNSIGNED NOT NULL DEFAULT 0,
	org_id          BIGINT UNSIGNED NOT NULL DEFAULT 0,
	direction       VARCHAR(16) NOT NULL DEFAULT 'any',
	auth_user       VARCHAR(320) NOT NULL DEFAULT '',
	mail_from       VARCHAR(320) NOT NULL DEFAULT '',
	rcpt_to         TEXT NOT NULL,
	subject         VARCHAR(255) NOT NULL DEFAULT '',
	moderators      TEXT NOT NULL,
	headers_json    MEDIUMTEXT NOT NULL,
	status          VARCHAR(16) NOT NULL DEFAULT 'pending',
	decision_by     VARCHAR(320) NOT NULL DEFAULT '',
	decision_reason VARCHAR(512) NOT NULL DEFAULT '',
	created_at      BIGINT NOT NULL,
	expires_at      BIGINT NOT NULL DEFAULT 0,
	decided_at      BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id),
	KEY idx_modq_status_id (status, id),
	KEY idx_modq_scope (scope_type, scope_id, status, id),
	KEY idx_modq_org_dom (org_id, domain_id, status, id),
	KEY idx_modq_expires (status, expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS moderation_settings (
	id                   TINYINT UNSIGNED NOT NULL,
	default_expire_hours INT NOT NULL DEFAULT 48,
	updated_at           BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT IGNORE INTO moderation_settings (id, default_expire_hours, updated_at)
VALUES (1, 48, 0);
