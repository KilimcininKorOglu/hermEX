-- Multi-tenant white-label branding extensions, uploaded branding assets,
-- system email HTML/text templates, global system email settings, and quota warning state.
ALTER TABLE orgs ADD COLUMN IF NOT EXISTS branding_json TEXT NULL;

CREATE TABLE IF NOT EXISTS branding_assets (
    id           BIGINT AUTO_INCREMENT PRIMARY KEY,
    scope_type   VARCHAR(16) NOT NULL,
    scope_id     BIGINT NOT NULL,
    kind         VARCHAR(16) NOT NULL,
    content_type VARCHAR(64) NOT NULL,
    data         MEDIUMBLOB NOT NULL,
    sha256       CHAR(64) NOT NULL,
    size_bytes   INT NOT NULL,
    updated_at   BIGINT NOT NULL DEFAULT 0,
    UNIQUE KEY uq_branding_asset (scope_type, scope_id, kind),
    INDEX idx_branding_asset_scope (scope_type, scope_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS system_email_templates (
    id               BIGINT AUTO_INCREMENT PRIMARY KEY,
    scope_type       VARCHAR(16) NOT NULL,
    scope_id         BIGINT NOT NULL DEFAULT 0,
    kind             VARCHAR(32) NOT NULL,
    enabled          TINYINT(1) NOT NULL DEFAULT 1,
    subject_template VARCHAR(512) NOT NULL DEFAULT '',
    html_template    MEDIUMTEXT NOT NULL,
    text_template    MEDIUMTEXT NOT NULL,
    updated_by       VARCHAR(255) NOT NULL DEFAULT '',
    updated_at       BIGINT NOT NULL DEFAULT 0,
    UNIQUE KEY uq_system_email_tpl (scope_type, scope_id, kind),
    INDEX idx_set_kind_scope (kind, scope_type, scope_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS system_email_settings (
    id                          TINYINT UNSIGNED NOT NULL PRIMARY KEY CHECK (id = 1),
    welcome_auto_send           TINYINT(1) NOT NULL DEFAULT 0,
    quota_warn_enabled          TINYINT(1) NOT NULL DEFAULT 1,
    quota_warn_threshold_pct    INT NOT NULL DEFAULT 85,
    quota_warn_cooldown_hours   INT NOT NULL DEFAULT 24,
    quota_warn_interval_minutes INT NOT NULL DEFAULT 60,
    updated_at                  BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS quota_warning_state (
    user_email        VARCHAR(255) NOT NULL PRIMARY KEY,
    last_warned_at    BIGINT NOT NULL DEFAULT 0,
    last_used_bytes   BIGINT NOT NULL DEFAULT 0,
    last_limit_bytes  BIGINT NOT NULL DEFAULT 0,
    last_percent      INT NOT NULL DEFAULT 0,
    warn_count        INT NOT NULL DEFAULT 0,
    updated_at        BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
