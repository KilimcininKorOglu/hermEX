CREATE TABLE IF NOT EXISTS jit_access_settings (
	id                  TINYINT NOT NULL PRIMARY KEY,
	enabled             TINYINT(1) NOT NULL DEFAULT 1,
	default_duration_min INT NOT NULL DEFAULT 60,
	max_duration_min    INT NOT NULL DEFAULT 240,
	min_reason_len      INT NOT NULL DEFAULT 10,
	require_approval    TINYINT(1) NOT NULL DEFAULT 0,
	notify_enabled      TINYINT(1) NOT NULL DEFAULT 1,
	allowed_permissions VARCHAR(512) NOT NULL DEFAULT 'ComplianceAdmin,DiscoveryManagement,SystemAdmin',
	updated_at          BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT IGNORE INTO jit_access_settings (
	id, enabled, default_duration_min, max_duration_min,
	min_reason_len, require_approval, notify_enabled, allowed_permissions, updated_at
) VALUES (
	1, 1, 60, 240,
	10, 0, 1, 'ComplianceAdmin,DiscoveryManagement,SystemAdmin', 0
);

CREATE TABLE IF NOT EXISTS jit_eligibilities (
	id               BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
	user_id          INT UNSIGNED NOT NULL,
	permission       VARCHAR(64) NOT NULL,
	params           VARCHAR(64) NOT NULL DEFAULT '',
	max_duration_min INT NOT NULL DEFAULT 240,
	require_approval TINYINT(1) NOT NULL DEFAULT 0,
	note             VARCHAR(512) NOT NULL DEFAULT '',
	created_by       VARCHAR(320) NOT NULL DEFAULT '',
	created_at       BIGINT NOT NULL,
	UNIQUE KEY uq_jit_elig (user_id, permission, params),
	KEY idx_jit_elig_user (user_id),
	CONSTRAINT fk_jit_elig_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS jit_grants (
	id                  BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
	user_id             INT UNSIGNED NOT NULL,
	eligibility_id      BIGINT NULL,
	permission          VARCHAR(64) NOT NULL,
	params              VARCHAR(64) NOT NULL DEFAULT '',
	reason              VARCHAR(1024) NOT NULL,
	status              VARCHAR(16) NOT NULL DEFAULT 'pending',
	requested_by        VARCHAR(320) NOT NULL DEFAULT '',
	approved_by         VARCHAR(320) NOT NULL DEFAULT '',
	approved_at         BIGINT NOT NULL DEFAULT 0,
	revoked_by          VARCHAR(320) NOT NULL DEFAULT '',
	revoked_at          BIGINT NOT NULL DEFAULT 0,
	decision_note       VARCHAR(512) NOT NULL DEFAULT '',
	starts_at           BIGINT NOT NULL DEFAULT 0,
	expires_at          BIGINT NOT NULL DEFAULT 0,
	expired_notified_at BIGINT NOT NULL DEFAULT 0,
	created_at          BIGINT NOT NULL,
	updated_at          BIGINT NOT NULL,
	KEY idx_jit_grants_active (user_id, status, expires_at),
	KEY idx_jit_grants_due (status, expires_at, id),
	CONSTRAINT fk_jit_grants_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
