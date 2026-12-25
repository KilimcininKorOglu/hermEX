-- Multi-tenant organization seat and resource quotas (0 = unlimited).
ALTER TABLE orgs
    ADD COLUMN IF NOT EXISTS max_users INT UNSIGNED NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS max_domains INT UNSIGNED NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS max_shared_mailboxes INT UNSIGNED NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS max_mlists INT UNSIGNED NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS max_storage_mb INT UNSIGNED NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS max_daily_sends INT UNSIGNED NOT NULL DEFAULT 0;

-- Track centrally allocated per-mailbox storage quota (KiB) so org caps can be
-- enforced atomically across pods without cross-node SQLite scans.
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS allocated_storage_kb INT UNSIGNED NOT NULL DEFAULT 0;

-- Shared UTC-day outbound external recipient counter per organization across all
-- daemons and cluster pods.
CREATE TABLE IF NOT EXISTS org_daily_sends (
    org_id     INT UNSIGNED NOT NULL,
    day_utc    CHAR(10) CHARACTER SET ascii NOT NULL,
    sent_count INT UNSIGNED NOT NULL DEFAULT 0,
    updated_at BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (org_id, day_utc)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
