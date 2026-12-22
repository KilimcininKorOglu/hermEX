CREATE TABLE IF NOT EXISTS admin_approval_settings (
	id               TINYINT NOT NULL PRIMARY KEY,
	enabled          TINYINT(1) NOT NULL DEFAULT 0,
	ttl_hours        INT NOT NULL DEFAULT 24,
	min_reason_len   INT NOT NULL DEFAULT 0,
	required_actions VARCHAR(512) NOT NULL DEFAULT 'ediscovery_export,system_admin_grant,domain_delete,archive_purge,litigation_hold_remove',
	updated_at       BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT IGNORE INTO admin_approval_settings (
	id, enabled, ttl_hours, min_reason_len, required_actions, updated_at
) VALUES (
	1, 0, 24, 0, 'ediscovery_export,system_admin_grant,domain_delete,archive_purge,litigation_hold_remove', 0
);

CREATE TABLE IF NOT EXISTS admin_approval_requests (
	id                   BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
	action               VARCHAR(64) NOT NULL,
	setting_key          VARCHAR(64) NOT NULL,
	target_type          VARCHAR(32) NOT NULL,
	target_label         VARCHAR(320) NOT NULL,
	scope_domain_id      BIGINT NOT NULL DEFAULT 0,
	scope_org_id         BIGINT NOT NULL DEFAULT 0,
	payload_json         MEDIUMTEXT NOT NULL,
	reason               VARCHAR(1024) NOT NULL DEFAULT '',
	status               VARCHAR(16) NOT NULL DEFAULT 'pending',
	requested_by_user_id INT UNSIGNED NOT NULL,
	requested_by_login   VARCHAR(320) NOT NULL,
	decided_by_user_id   INT UNSIGNED NULL,
	decided_by_login     VARCHAR(320) NOT NULL DEFAULT '',
	decision_note        VARCHAR(512) NOT NULL DEFAULT '',
	result_json          MEDIUMTEXT NOT NULL,
	error_text           VARCHAR(1024) NOT NULL DEFAULT '',
	created_at           BIGINT NOT NULL,
	updated_at           BIGINT NOT NULL,
	expires_at           BIGINT NOT NULL,
	decided_at           BIGINT NOT NULL DEFAULT 0,
	executed_at          BIGINT NOT NULL DEFAULT 0,
	KEY idx_admin_approvals_status (status, expires_at, id),
	KEY idx_admin_approvals_req_user (requested_by_user_id, created_at),
	KEY idx_admin_approvals_action (action, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
