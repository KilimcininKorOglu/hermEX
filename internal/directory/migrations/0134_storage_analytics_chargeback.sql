-- Multi-tenant storage analytics snapshots, attachment type distribution,
-- chargeback rate plans, settings, and protocol last-login tracking.
ALTER TABLE users ADD COLUMN IF NOT EXISTS last_login_at BIGINT NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS storage_usage_snapshots (
    snapshot_date   CHAR(10) NOT NULL,
    user_id         BIGINT NOT NULL,
    user_email      VARCHAR(255) NOT NULL,
    domain_id       BIGINT NOT NULL,
    org_id          BIGINT NOT NULL DEFAULT 0,
    account_kind    VARCHAR(24) NOT NULL DEFAULT 'user',
    used_bytes      BIGINT NOT NULL DEFAULT 0,
    quota_bytes     BIGINT NOT NULL DEFAULT 0,
    message_count   BIGINT NOT NULL DEFAULT 0,
    attachment_bytes BIGINT NOT NULL DEFAULT 0,
    attachment_count BIGINT NOT NULL DEFAULT 0,
    last_message_at BIGINT NOT NULL DEFAULT 0,
    last_login_at   BIGINT NOT NULL DEFAULT 0,
    created_at      BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (snapshot_date, user_id),
    INDEX idx_sus_org_date (org_id, snapshot_date),
    INDEX idx_sus_dom_date (domain_id, snapshot_date)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS storage_attachment_stats (
    snapshot_date   CHAR(10) NOT NULL,
    user_id         BIGINT NOT NULL,
    domain_id       BIGINT NOT NULL,
    org_id          BIGINT NOT NULL DEFAULT 0,
    file_type       VARCHAR(64) NOT NULL,
    mime_type       VARCHAR(128) NOT NULL DEFAULT '',
    total_bytes     BIGINT NOT NULL DEFAULT 0,
    item_count      BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (snapshot_date, user_id, file_type),
    INDEX idx_sas_org_date (org_id, snapshot_date),
    INDEX idx_sas_dom_date (domain_id, snapshot_date)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS chargeback_rate_plans (
    org_id                     BIGINT NOT NULL PRIMARY KEY,
    currency                   CHAR(3) NOT NULL DEFAULT 'USD',
    price_per_mailbox_cents    BIGINT NOT NULL DEFAULT 0,
    price_per_shared_cents     BIGINT NOT NULL DEFAULT 0,
    included_gib_per_mailbox   DOUBLE NOT NULL DEFAULT 0,
    price_per_gib_cents        BIGINT NOT NULL DEFAULT 0,
    price_per_1k_outbound_cents BIGINT NOT NULL DEFAULT 0,
    updated_at                 BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS storage_analytics_settings (
    id                      TINYINT UNSIGNED NOT NULL PRIMARY KEY CHECK (id = 1),
    enabled                 TINYINT(1) NOT NULL DEFAULT 1,
    snapshot_hour_utc       INT NOT NULL DEFAULT 2,
    inactive_days_default   INT NOT NULL DEFAULT 90,
    retention_days          INT NOT NULL DEFAULT 365,
    updated_at              BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
