-- Offline Address Book (OAB) configuration, tenant container GUIDs, and
-- per-address-list sequence/hash metadata. Idempotent.
CREATE TABLE IF NOT EXISTS oab_settings (
	id              INT NOT NULL,
	enabled         TINYINT(1) NOT NULL DEFAULT 1,
	refresh_minutes INT NOT NULL DEFAULT 60,
	diff_retention  INT NOT NULL DEFAULT 7,
	updated_at      BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS oab_tenants (
	scope_type    VARCHAR(16) NOT NULL,
	scope_id      BIGINT UNSIGNED NOT NULL,
	oab_guid      CHAR(36) CHARACTER SET ascii NOT NULL,
	last_built_at BIGINT NOT NULL DEFAULT 0,
	last_error    TEXT NOT NULL,
	PRIMARY KEY (scope_type, scope_id),
	UNIQUE KEY oab_tenants_guid_uq (oab_guid)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS oab_oals (
	oab_guid          CHAR(36) CHARACTER SET ascii NOT NULL,
	list_key          VARCHAR(32) CHARACTER SET ascii NOT NULL,
	oal_guid          CHAR(36) CHARACTER SET ascii NOT NULL,
	seq               INT NOT NULL DEFAULT 0,
	record_count      INT NOT NULL DEFAULT 0,
	content_hash      CHAR(64) CHARACTER SET ascii NOT NULL DEFAULT '',
	full_size         BIGINT NOT NULL DEFAULT 0,
	uncompressed_size BIGINT NOT NULL DEFAULT 0,
	diff_count        INT NOT NULL DEFAULT 0,
	updated_at        BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (oab_guid, list_key),
	UNIQUE KEY oab_oals_guid_uq (oal_guid)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
