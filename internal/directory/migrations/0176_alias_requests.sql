-- 0176_alias_requests.sql
-- Adds optional expiry to aliases for temporary self-service aliases and
-- introduces DB-backed policy settings for user-submitted alias requests
-- routed through admin_approval_requests (action = 'alias_create').

ALTER TABLE aliases
	ADD COLUMN IF NOT EXISTS expires_at BIGINT NOT NULL DEFAULT 0,
	ADD KEY IF NOT EXISTS idx_aliases_expires (expires_at);

CREATE TABLE IF NOT EXISTS alias_request_settings (
	id                   TINYINT NOT NULL PRIMARY KEY,
	enabled              TINYINT(1) NOT NULL DEFAULT 0,
	allow_temporary      TINYINT(1) NOT NULL DEFAULT 1,
	max_pending_per_user INT NOT NULL DEFAULT 5,
	max_temporary_days   INT NOT NULL DEFAULT 365,
	request_ttl_hours    INT NOT NULL DEFAULT 168,
	updated_at           BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT IGNORE INTO alias_request_settings (
	id, enabled, allow_temporary, max_pending_per_user, max_temporary_days, request_ttl_hours, updated_at
) VALUES (
	1, 0, 1, 5, 365, 168, 0
);
