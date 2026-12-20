-- Automated backup restore drills and item-level restore history.
-- Extends backup_policies with per-policy restore drill scheduling fields and records
-- isolated verification drill results plus granular item/folder restore audits.

ALTER TABLE backup_policies
    ADD COLUMN IF NOT EXISTS drill_mode        VARCHAR(16) NOT NULL DEFAULT 'disabled',
    ADD COLUMN IF NOT EXISTS drill_next_run_at BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS drill_last_run_at BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS drill_last_status VARCHAR(16) NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS drill_last_error  VARCHAR(512) NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS backup_restore_drills (
    id                     BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    run_id                 BIGINT NOT NULL,
    policy_id              BIGINT NOT NULL,
    policy_name            VARCHAR(128) NOT NULL,
    target_id              BIGINT NOT NULL DEFAULT 0,
    target_name            VARCHAR(128) NOT NULL DEFAULT '',
    scope                  VARCHAR(16) NOT NULL,
    trigger_kind           VARCHAR(16) NOT NULL DEFAULT 'manual',
    status                 VARCHAR(16) NOT NULL,
    db_checked             TINYINT(1) NOT NULL DEFAULT 0,
    db_tables_verified     INT NOT NULL DEFAULT 0,
    db_rows_verified       BIGINT NOT NULL DEFAULT 0,
    mailboxes_checked      INT NOT NULL DEFAULT 0,
    mailboxes_passed       INT NOT NULL DEFAULT 0,
    folders_checked        INT NOT NULL DEFAULT 0,
    items_checked          INT NOT NULL DEFAULT 0,
    calendar_items_checked INT NOT NULL DEFAULT 0,
    duration_ms            BIGINT NOT NULL DEFAULT 0,
    summary_json           MEDIUMTEXT NOT NULL,
    error_message          VARCHAR(512) NOT NULL DEFAULT '',
    started_at             BIGINT NOT NULL,
    finished_at            BIGINT NOT NULL DEFAULT 0,
    KEY idx_backup_drills_run (run_id),
    KEY idx_backup_drills_policy (policy_id, started_at),
    KEY idx_backup_drills_status (status, finished_at),
    CONSTRAINT fk_backup_drills_run
        FOREIGN KEY (run_id) REFERENCES backup_runs(id) ON DELETE CASCADE,
    CONSTRAINT fk_backup_drills_policy
        FOREIGN KEY (policy_id) REFERENCES backup_policies(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS backup_item_restores (
    id                 BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    run_id             BIGINT NOT NULL DEFAULT 0,
    source_mailbox     VARCHAR(255) NOT NULL,
    target_mailbox     VARCHAR(255) NOT NULL,
    restore_mode       VARCHAR(16) NOT NULL,
    destination_mode   VARCHAR(32) NOT NULL,
    destination_folder VARCHAR(255) NOT NULL DEFAULT '',
    requested_count    INT NOT NULL DEFAULT 0,
    restored_count     INT NOT NULL DEFAULT 0,
    skipped_count      INT NOT NULL DEFAULT 0,
    failed_count       INT NOT NULL DEFAULT 0,
    actor              VARCHAR(255) NOT NULL DEFAULT '',
    status             VARCHAR(16) NOT NULL,
    error_message      VARCHAR(512) NOT NULL DEFAULT '',
    created_at         BIGINT NOT NULL,
    KEY idx_backup_item_restores_created (created_at),
    KEY idx_backup_item_restores_run (run_id),
    KEY idx_backup_item_restores_target (target_mailbox, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
