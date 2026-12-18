-- SCIM 2.0 provisioning tokens and stable resource links (RFC 7643 / 7644).
-- Keeps users.externid and mlists.externid untouched for LDAP/AD sync.

CREATE TABLE IF NOT EXISTS scim_tokens (
	id                BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	name              VARCHAR(128) NOT NULL,
	token_prefix      VARCHAR(16) CHARACTER SET ascii NOT NULL,
	token_hash        CHAR(64) CHARACTER SET ascii NOT NULL,
	scope_type        VARCHAR(16) CHARACTER SET ascii NOT NULL,
	scope_id          BIGINT UNSIGNED NOT NULL DEFAULT 0,
	default_domain_id BIGINT UNSIGNED NOT NULL DEFAULT 0,
	delete_mode       VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'suspend',
	enabled           TINYINT(1) NOT NULL DEFAULT 1,
	created_by        VARCHAR(320) CHARACTER SET ascii NOT NULL DEFAULT '',
	created_at        BIGINT NOT NULL,
	expires_at        BIGINT NOT NULL DEFAULT 0,
	last_used_at      BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id),
	UNIQUE KEY uq_scim_tokens_hash (token_hash),
	KEY idx_scim_tokens_scope (scope_type, scope_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS scim_user_links (
	user_id     INT UNSIGNED NOT NULL,
	scim_id     VARCHAR(64) CHARACTER SET ascii NOT NULL,
	external_id VARCHAR(255) NOT NULL DEFAULT '',
	created_at  BIGINT NOT NULL,
	updated_at  BIGINT NOT NULL,
	version     BIGINT UNSIGNED NOT NULL DEFAULT 1,
	PRIMARY KEY (user_id),
	UNIQUE KEY uq_scim_user_links_scim_id (scim_id),
	KEY idx_scim_user_links_external_id (external_id),
	CONSTRAINT scim_user_links_user_fk FOREIGN KEY (user_id)
		REFERENCES users (id) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS scim_group_links (
	mlist_id     INT UNSIGNED NOT NULL,
	scim_id      VARCHAR(64) CHARACTER SET ascii NOT NULL,
	external_id  VARCHAR(255) NOT NULL DEFAULT '',
	display_name VARCHAR(255) NOT NULL DEFAULT '',
	created_at   BIGINT NOT NULL,
	updated_at   BIGINT NOT NULL,
	version      BIGINT UNSIGNED NOT NULL DEFAULT 1,
	PRIMARY KEY (mlist_id),
	UNIQUE KEY uq_scim_group_links_scim_id (scim_id),
	KEY idx_scim_group_links_external_id (external_id),
	CONSTRAINT scim_group_links_mlist_fk FOREIGN KEY (mlist_id)
		REFERENCES mlists (id) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
