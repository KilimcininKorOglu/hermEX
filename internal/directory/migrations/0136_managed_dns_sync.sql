-- Managed DNS synchronization settings, per-domain policies, and run history.
-- Reuses acme_dns_providers profiles so ACME DNS-01, DKIM rotation, and
-- automated DNS record drift detection/repair share one credential store.

CREATE TABLE IF NOT EXISTS dns_sync_settings (
    id                     TINYINT NOT NULL PRIMARY KEY,
    enabled                TINYINT(1) NOT NULL DEFAULT 0,
    check_interval_minutes INT NOT NULL DEFAULT 60,
    default_ttl_seconds    INT NOT NULL DEFAULT 300,
    run_retention_days     INT NOT NULL DEFAULT 30,
    updated_at             BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT IGNORE INTO dns_sync_settings (id) VALUES (1);

CREATE TABLE IF NOT EXISTS domain_dns_sync_policies (
    domain_id              BIGINT NOT NULL PRIMARY KEY,
    mode                   VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'disabled',
    provider_id            BIGINT NULL DEFAULT NULL,
    zone_name              VARCHAR(255) NOT NULL DEFAULT '',
    record_groups_json     TEXT NOT NULL,
    ttl_seconds            INT NOT NULL DEFAULT 0,
    check_interval_minutes INT NOT NULL DEFAULT 0,
    last_checked_at        BIGINT NOT NULL DEFAULT 0,
    last_synced_at         BIGINT NOT NULL DEFAULT 0,
    last_status            VARCHAR(32) CHARACTER SET ascii NOT NULL DEFAULT '',
    last_drift_count       INT NOT NULL DEFAULT 0,
    last_error             VARCHAR(512) NOT NULL DEFAULT '',
    updated_at             BIGINT NOT NULL DEFAULT 0,
    KEY idx_dns_sync_policies_mode (mode, last_checked_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS dns_sync_runs (
    id                BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    domain_id         BIGINT NOT NULL,
    domain_name       VARCHAR(255) NOT NULL,
    provider_id       BIGINT NOT NULL DEFAULT 0,
    provider_name     VARCHAR(128) NOT NULL DEFAULT '',
    trigger_kind      VARCHAR(32) CHARACTER SET ascii NOT NULL,
    mode              VARCHAR(16) CHARACTER SET ascii NOT NULL,
    dry_run           TINYINT(1) NOT NULL DEFAULT 0,
    status            VARCHAR(32) CHARACTER SET ascii NOT NULL,
    in_sync_count     INT NOT NULL DEFAULT 0,
    drift_count       INT NOT NULL DEFAULT 0,
    applied_count     INT NOT NULL DEFAULT 0,
    skipped_count     INT NOT NULL DEFAULT 0,
    out_of_zone_count INT NOT NULL DEFAULT 0,
    error_count       INT NOT NULL DEFAULT 0,
    details_json      MEDIUMTEXT NOT NULL,
    error_message     VARCHAR(512) NOT NULL DEFAULT '',
    started_at        BIGINT NOT NULL DEFAULT 0,
    finished_at       BIGINT NOT NULL DEFAULT 0,
    actor             VARCHAR(255) NOT NULL DEFAULT '',
    KEY idx_dns_sync_runs_domain (domain_id, started_at),
    KEY idx_dns_sync_runs_status (status, started_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
