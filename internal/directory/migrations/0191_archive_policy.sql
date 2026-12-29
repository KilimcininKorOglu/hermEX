-- Expand: archive password-protection and zip-bomb policy settings.
-- Global defaults run in warn mode so existing mail flow is never silently blocked.
CREATE TABLE IF NOT EXISTS archive_policy_settings (
	id                      TINYINT NOT NULL,
	enabled                 TINYINT(1) NOT NULL DEFAULT 1,
	encrypted_action        VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'warn',
	bomb_action             VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'warn',
	max_ratio               INT NOT NULL DEFAULT 100,
	max_uncompressed_bytes  BIGINT NOT NULL DEFAULT 104857600,
	max_entries             INT NOT NULL DEFAULT 1000,
	max_depth               INT NOT NULL DEFAULT 3,
	exempt_office_encrypted TINYINT(1) NOT NULL DEFAULT 0,
	updated_at              BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT IGNORE INTO archive_policy_settings
	(id, enabled, encrypted_action, bomb_action, max_ratio, max_uncompressed_bytes, max_entries, max_depth, exempt_office_encrypted, updated_at)
VALUES (1, 1, 'warn', 'warn', 100, 104857600, 1000, 3, 0, 0);

CREATE TABLE IF NOT EXISTS domain_archive_policies (
	domain_id               INT UNSIGNED NOT NULL,
	enabled                 TINYINT(1) NOT NULL DEFAULT 1,
	encrypted_action        VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'warn',
	bomb_action             VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'warn',
	max_ratio               INT NOT NULL DEFAULT 100,
	max_uncompressed_bytes  BIGINT NOT NULL DEFAULT 104857600,
	max_entries             INT NOT NULL DEFAULT 1000,
	max_depth               INT NOT NULL DEFAULT 3,
	exempt_office_encrypted TINYINT(1) NOT NULL DEFAULT 0,
	updated_at              BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (domain_id),
	CONSTRAINT domain_archive_policies_domain_fk FOREIGN KEY (domain_id)
		REFERENCES domains (id) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
