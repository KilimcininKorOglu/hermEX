-- 0149_abp_and_hab.sql
-- Adds Address Book Policies (ABP / segmented GAL, room list, and OAB scopes)
-- and Hierarchical Address Book (HAB department tree and manager org chart).

CREATE TABLE IF NOT EXISTS address_book_policies (
	id                     BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
	name                   VARCHAR(128) NOT NULL,
	scope_type             VARCHAR(16) NOT NULL DEFAULT 'org',
	scope_id               BIGINT UNSIGNED NOT NULL,
	enabled                TINYINT(1) NOT NULL DEFAULT 1,
	gal_domains_json       TEXT NOT NULL,
	gal_departments_json   TEXT NOT NULL,
	gal_offices_json       TEXT NOT NULL,
	gal_companies_json     TEXT NOT NULL,
	gal_filter_expr        TEXT NOT NULL,
	room_domains_json      TEXT NOT NULL,
	room_departments_json  TEXT NOT NULL,
	room_offices_json      TEXT NOT NULL,
	room_filter_expr       TEXT NOT NULL,
	block_cross_abp_fb     TINYINT(1) NOT NULL DEFAULT 0,
	note                   VARCHAR(512) NOT NULL DEFAULT '',
	created_at             BIGINT NOT NULL DEFAULT 0,
	updated_at             BIGINT NOT NULL DEFAULT 0,
	UNIQUE KEY uniq_abp_scope_name (scope_type, scope_id, name),
	KEY idx_abp_scope (scope_type, scope_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS abp_domain_defaults (
	domain_id   BIGINT UNSIGNED NOT NULL PRIMARY KEY,
	abp_id      BIGINT UNSIGNED NOT NULL,
	updated_at  BIGINT NOT NULL DEFAULT 0,
	KEY idx_abp_dom_abp (abp_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS abp_user_assignments (
	user_id     BIGINT UNSIGNED NOT NULL PRIMARY KEY,
	abp_id      BIGINT UNSIGNED NOT NULL,
	updated_at  BIGINT NOT NULL DEFAULT 0,
	KEY idx_abp_user_abp (abp_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS hab_groups (
	id               BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
	scope_type       VARCHAR(16) NOT NULL DEFAULT 'org',
	scope_id         BIGINT UNSIGNED NOT NULL,
	parent_id        BIGINT UNSIGNED NULL,
	name             VARCHAR(128) NOT NULL,
	email            VARCHAR(255) NOT NULL DEFAULT '',
	description      VARCHAR(512) NOT NULL DEFAULT '',
	seniority_index  INT NOT NULL DEFAULT 0,
	auto_department  VARCHAR(128) NOT NULL DEFAULT '',
	enabled          TINYINT(1) NOT NULL DEFAULT 1,
	created_at       BIGINT NOT NULL DEFAULT 0,
	updated_at       BIGINT NOT NULL DEFAULT 0,
	KEY idx_hab_scope (scope_type, scope_id),
	KEY idx_hab_parent (parent_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS hab_members (
	group_id         BIGINT UNSIGNED NOT NULL,
	member_email     VARCHAR(255) NOT NULL,
	seniority_index  INT NOT NULL DEFAULT 0,
	PRIMARY KEY (group_id, member_email),
	KEY idx_hab_member_email (member_email)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS user_org_hierarchy (
	user_id          BIGINT UNSIGNED NOT NULL PRIMARY KEY,
	manager_email    VARCHAR(255) NOT NULL DEFAULT '',
	seniority_index  INT NOT NULL DEFAULT 0,
	updated_at       BIGINT NOT NULL DEFAULT 0,
	KEY idx_uoh_manager (manager_email)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
