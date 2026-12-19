-- Expiring Forwards & Temporary Delegate/Send-As/Send-On-Behalf Grants.
-- Extends forwards with optional expiry metadata and adds policy settings plus
-- the lifecycle table that tracks pre-expiry reminders, revocations, and audit state.

ALTER TABLE forwards
	ADD COLUMN IF NOT EXISTS expires_at BIGINT NOT NULL DEFAULT 0,
	ADD COLUMN IF NOT EXISTS note       VARCHAR(512) NOT NULL DEFAULT '',
	ADD COLUMN IF NOT EXISTS created_by VARCHAR(320) NOT NULL DEFAULT '',
	ADD COLUMN IF NOT EXISTS updated_at BIGINT NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS expiring_grant_settings (
	id                              TINYINT UNSIGNED NOT NULL,
	notifications_enabled           TINYINT(1) NOT NULL DEFAULT 1,
	pre_expiry_warning_hours        INT UNSIGNED NOT NULL DEFAULT 24,
	max_forward_days                INT UNSIGNED NOT NULL DEFAULT 0,
	max_delegate_days               INT UNSIGNED NOT NULL DEFAULT 0,
	require_expiry_external_forward TINYINT(1) NOT NULL DEFAULT 0,
	allow_user_self_forward         TINYINT(1) NOT NULL DEFAULT 1,
	allow_user_external_forward     TINYINT(1) NOT NULL DEFAULT 0,
	updated_at                      BIGINT NOT NULL DEFAULT 0,
	updated_by                      VARCHAR(320) NOT NULL DEFAULT '',
	PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT IGNORE INTO expiring_grant_settings (
	id,
	notifications_enabled,
	pre_expiry_warning_hours,
	max_forward_days,
	max_delegate_days,
	require_expiry_external_forward,
	allow_user_self_forward,
	allow_user_external_forward,
	updated_at,
	updated_by
) VALUES (1, 1, 24, 0, 0, 0, 1, 0, 0, '');

CREATE TABLE IF NOT EXISTS expiring_grants (
	id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	owner_username      VARCHAR(320) CHARACTER SET ascii NOT NULL,
	domain_id           BIGINT UNSIGNED NOT NULL DEFAULT 0,
	grant_type          VARCHAR(24) CHARACTER SET ascii NOT NULL,
	target              VARCHAR(320) CHARACTER SET ascii NOT NULL,
	forward_type        TINYINT NOT NULL DEFAULT 0,
	reason              VARCHAR(512) NOT NULL DEFAULT '',
	status              VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'active',
	expires_at          BIGINT NOT NULL,
	pre_notified_at     BIGINT NOT NULL DEFAULT 0,
	expired_notified_at BIGINT NOT NULL DEFAULT 0,
	revoked_at          BIGINT NOT NULL DEFAULT 0,
	revoked_by          VARCHAR(320) NOT NULL DEFAULT '',
	last_error          VARCHAR(512) NOT NULL DEFAULT '',
	created_by          VARCHAR(320) NOT NULL DEFAULT '',
	created_at          BIGINT NOT NULL,
	updated_at          BIGINT NOT NULL,
	PRIMARY KEY (id),
	KEY idx_exp_grants_due (status, expires_at, id),
	KEY idx_exp_grants_owner (owner_username, grant_type, status),
	KEY idx_exp_grants_domain (domain_id, status, expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
