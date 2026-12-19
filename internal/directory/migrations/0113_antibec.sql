-- External sender warning banner and Anti-BEC / lookalike domain policies, VIPs, and event logs.

CREATE TABLE IF NOT EXISTS antibec_policies (
	id                      BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	scope_type              VARCHAR(16) CHARACTER SET ascii NOT NULL,
	scope_id                BIGINT UNSIGNED NOT NULL DEFAULT 0,
	external_tag_enabled    TINYINT(1) NOT NULL DEFAULT 1,
	external_banner_enabled TINYINT(1) NOT NULL DEFAULT 0,
	external_banner_html    TEXT NOT NULL,
	external_banner_text    TEXT NOT NULL,
	external_subject_prefix VARCHAR(64) NOT NULL DEFAULT '',
	allowlist_json          TEXT NOT NULL,
	bec_enabled             TINYINT(1) NOT NULL DEFAULT 1,
	auto_protect_directory  TINYINT(1) NOT NULL DEFAULT 1,
	protect_own_domains     TINYINT(1) NOT NULL DEFAULT 1,
	protected_domains_json  TEXT NOT NULL,
	lookalike_max_distance  TINYINT UNSIGNED NOT NULL DEFAULT 1,
	vip_action              VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'tag',
	lookalike_action        VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'tag',
	updated_at              BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id),
	UNIQUE KEY uq_antibec_scope (scope_type, scope_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT IGNORE INTO antibec_policies (
	scope_type, scope_id, external_tag_enabled, external_banner_enabled,
	external_banner_html, external_banner_text, external_subject_prefix,
	allowlist_json, bec_enabled, auto_protect_directory, protect_own_domains,
	protected_domains_json, lookalike_max_distance, vip_action, lookalike_action, updated_at
) VALUES (
	'global', 0, 1, 0,
	'', '', '',
	'[]', 1, 1, 1,
	'[]', 1, 'tag', 'tag', 0
);

CREATE TABLE IF NOT EXISTS antibec_vips (
	id           BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	scope_type   VARCHAR(16) CHARACTER SET ascii NOT NULL,
	scope_id     BIGINT UNSIGNED NOT NULL DEFAULT 0,
	display_name VARCHAR(255) NOT NULL,
	email        VARCHAR(320) NOT NULL DEFAULT '',
	aliases_json TEXT NOT NULL,
	created_by   VARCHAR(320) NOT NULL DEFAULT '',
	created_at   BIGINT NOT NULL,
	PRIMARY KEY (id),
	KEY idx_antibec_vips_scope (scope_type, scope_id, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS antibec_events (
	id             BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	domain_id      BIGINT UNSIGNED NOT NULL DEFAULT 0,
	recipient      VARCHAR(320) NOT NULL,
	sender_email   VARCHAR(320) NOT NULL,
	sender_name    VARCHAR(255) NOT NULL DEFAULT '',
	subject        VARCHAR(255) NOT NULL DEFAULT '',
	message_id     VARCHAR(512) NOT NULL DEFAULT '',
	match_type     VARCHAR(32) CHARACTER SET ascii NOT NULL,
	matched_target VARCHAR(320) NOT NULL DEFAULT '',
	reason         VARCHAR(512) NOT NULL DEFAULT '',
	action_taken   VARCHAR(16) CHARACTER SET ascii NOT NULL,
	quarantine_id  BIGINT UNSIGNED NOT NULL DEFAULT 0,
	occurred_at    BIGINT NOT NULL,
	PRIMARY KEY (id),
	KEY idx_antibec_events_time (occurred_at, id),
	KEY idx_antibec_events_dom (domain_id, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
