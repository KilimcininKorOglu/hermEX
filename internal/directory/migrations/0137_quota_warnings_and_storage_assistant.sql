-- Multi-threshold quota warnings, org/domain override policies, and escalation state tracking.
ALTER TABLE system_email_settings
    ADD COLUMN IF NOT EXISTS quota_warn_thresholds VARCHAR(64) NOT NULL DEFAULT '80,90,95',
    ADD COLUMN IF NOT EXISTS quota_warn_notify_admin TINYINT(1) NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS quota_warn_admin_threshold_pct INT NOT NULL DEFAULT 95,
    ADD COLUMN IF NOT EXISTS quota_warn_admin_email VARCHAR(255) NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS quota_warning_policies (
    id                  BIGINT AUTO_INCREMENT PRIMARY KEY,
    scope_type          VARCHAR(16) NOT NULL,
    scope_id            BIGINT NOT NULL,
    enabled             TINYINT(1) NOT NULL DEFAULT 1,
    thresholds          VARCHAR(64) NOT NULL DEFAULT '80,90,95',
    cooldown_hours      INT NOT NULL DEFAULT 24,
    notify_admin        TINYINT(1) NOT NULL DEFAULT 0,
    admin_threshold_pct INT NOT NULL DEFAULT 95,
    admin_email         VARCHAR(255) NOT NULL DEFAULT '',
    updated_by          VARCHAR(255) NOT NULL DEFAULT '',
    updated_at          BIGINT NOT NULL DEFAULT 0,
    UNIQUE KEY uq_qwp_scope (scope_type, scope_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

ALTER TABLE quota_warning_state
    ADD COLUMN IF NOT EXISTS last_threshold_pct INT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS last_admin_warned_at BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS last_admin_threshold_pct INT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS domain_name VARCHAR(255) NOT NULL DEFAULT '',
    ADD INDEX IF NOT EXISTS idx_qws_threshold (last_threshold_pct);
