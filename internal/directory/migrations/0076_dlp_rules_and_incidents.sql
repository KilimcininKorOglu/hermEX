-- Data Loss Prevention (DLP) rules and masked incident audit records.
-- Rules can be scoped globally (scope_type='global', scope_id=0), to an
-- organization (scope_type='org', scope_id=orgs.id), or to a domain
-- (scope_type='domain', scope_id=domains.id). Evaluation runs in
-- global -> org -> domain order, then priority ASC, id ASC.
-- Incident logs store masked match previews only; raw secrets are never saved.
-- Idempotent.
CREATE TABLE IF NOT EXISTS dlp_rules (
	id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	name            VARCHAR(128) NOT NULL,
	scope_type      VARCHAR(16) NOT NULL DEFAULT 'global',
	scope_id        BIGINT UNSIGNED NOT NULL DEFAULT 0,
	priority        INT NOT NULL DEFAULT 100,
	enabled         TINYINT(1) NOT NULL DEFAULT 1,
	direction       VARCHAR(16) NOT NULL DEFAULT 'outbound',
	stop_processing TINYINT(1) NOT NULL DEFAULT 0,
	detectors_json  MEDIUMTEXT NOT NULL,
	exceptions_json MEDIUMTEXT NOT NULL,
	action          VARCHAR(16) NOT NULL DEFAULT 'warn',
	reject_reason   VARCHAR(255) NOT NULL DEFAULT '',
	policy_tip      VARCHAR(512) NOT NULL DEFAULT '',
	allow_override  TINYINT(1) NOT NULL DEFAULT 1,
	notify_admins   TINYINT(1) NOT NULL DEFAULT 0,
	notify_emails   TEXT NOT NULL,
	moderators      TEXT NOT NULL,
	expire_hours    INT NOT NULL DEFAULT 0,
	created_at      BIGINT NOT NULL,
	updated_at      BIGINT NOT NULL,
	PRIMARY KEY (id),
	KEY idx_dlp_rules_scope (scope_type, scope_id, priority, id),
	KEY idx_dlp_rules_active (enabled, priority, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS dlp_incidents (
	id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	rule_id         BIGINT UNSIGNED NOT NULL DEFAULT 0,
	rule_name       VARCHAR(128) NOT NULL DEFAULT '',
	scope_type      VARCHAR(16) NOT NULL DEFAULT 'global',
	scope_id        BIGINT UNSIGNED NOT NULL DEFAULT 0,
	domain_id       BIGINT UNSIGNED NOT NULL DEFAULT 0,
	org_id          BIGINT UNSIGNED NOT NULL DEFAULT 0,
	direction       VARCHAR(16) NOT NULL DEFAULT 'outbound',
	action          VARCHAR(16) NOT NULL DEFAULT 'warn',
	sender          VARCHAR(320) NOT NULL DEFAULT '',
	recipients      TEXT NOT NULL,
	subject         VARCHAR(255) NOT NULL DEFAULT '',
	matches_json    MEDIUMTEXT NOT NULL,
	total_matches   INT NOT NULL DEFAULT 0,
	override_reason VARCHAR(512) NOT NULL DEFAULT '',
	created_at      BIGINT NOT NULL,
	PRIMARY KEY (id),
	KEY idx_dlp_inc_created (created_at, id),
	KEY idx_dlp_inc_scope (scope_type, scope_id, id),
	KEY idx_dlp_inc_org_dom (org_id, domain_id, id),
	KEY idx_dlp_inc_action (action, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
