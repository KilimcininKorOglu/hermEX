-- Scheduled DKIM key rotation lifecycle, global defaults, and per-domain policies.

ALTER TABLE dkim_keys
	ADD COLUMN IF NOT EXISTS status VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'pending_dns',
	ADD COLUMN IF NOT EXISTS key_type VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'rsa',
	ADD COLUMN IF NOT EXISTS dns_published TINYINT(1) NOT NULL DEFAULT 0,
	ADD COLUMN IF NOT EXISTS dns_verified_at BIGINT NOT NULL DEFAULT 0,
	ADD COLUMN IF NOT EXISTS activated_at BIGINT NOT NULL DEFAULT 0,
	ADD COLUMN IF NOT EXISTS retire_after BIGINT NOT NULL DEFAULT 0,
	ADD COLUMN IF NOT EXISTS retired_at BIGINT NOT NULL DEFAULT 0;

UPDATE dkim_keys
   SET status = 'active'
 WHERE status = 'pending_dns' AND (active = 1 OR enabled = 1);

UPDATE dkim_keys
   SET key_type = 'ed25519'
 WHERE LOWER(public_txt) LIKE '%k=ed25519%';

UPDATE dkim_keys
   SET activated_at = created_at
 WHERE status = 'active' AND activated_at = 0;

CREATE TABLE IF NOT EXISTS dkim_rotation_defaults (
	id                         INT NOT NULL PRIMARY KEY,
	enabled                    TINYINT(1) NOT NULL DEFAULT 0,
	interval_days              INT NOT NULL DEFAULT 90,
	grace_period_days          INT NOT NULL DEFAULT 14,
	key_type                   VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'rsa',
	selector_prefix            VARCHAR(32) CHARACTER SET ascii NOT NULL DEFAULT 'hermex',
	auto_publish_dns           TINYINT(1) NOT NULL DEFAULT 1,
	revoke_mode                VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'delete',
	dns_check_interval_minutes INT NOT NULL DEFAULT 5,
	updated_at                 BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS dkim_rotation_policies (
	domain           VARCHAR(255) CHARACTER SET ascii NOT NULL PRIMARY KEY,
	enabled          TINYINT(1) NULL DEFAULT NULL,
	interval_days    INT NULL DEFAULT NULL,
	grace_period_days INT NULL DEFAULT NULL,
	key_type         VARCHAR(16) CHARACTER SET ascii NULL DEFAULT NULL,
	selector_prefix  VARCHAR(32) CHARACTER SET ascii NULL DEFAULT NULL,
	auto_publish_dns TINYINT(1) NULL DEFAULT NULL,
	revoke_mode      VARCHAR(16) CHARACTER SET ascii NULL DEFAULT NULL,
	dns_provider_id  BIGINT NULL DEFAULT NULL,
	last_rotated_at  BIGINT NOT NULL DEFAULT 0,
	last_checked_at  BIGINT NOT NULL DEFAULT 0,
	last_error       VARCHAR(512) NOT NULL DEFAULT '',
	updated_at       BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
