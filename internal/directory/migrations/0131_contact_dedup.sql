-- Global operator policy and undo snapshot history for contact deduplication and enrichment.
CREATE TABLE IF NOT EXISTS contact_dedup_settings (
    id                        TINYINT UNSIGNED NOT NULL PRIMARY KEY CHECK (id = 1),
    enabled                   TINYINT(1) NOT NULL DEFAULT 1,
    allow_gal_enrichment      TINYINT(1) NOT NULL DEFAULT 1,
    allow_mail_enrichment     TINYINT(1) NOT NULL DEFAULT 1,
    allow_cross_folder        TINYINT(1) NOT NULL DEFAULT 1,
    name_similarity_threshold DOUBLE NOT NULL DEFAULT 0.85,
    max_mail_scan_messages    INT NOT NULL DEFAULT 200,
    undo_retention_days       INT NOT NULL DEFAULT 30,
    updated_at                BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS contact_merge_history (
    id                 BIGINT AUTO_INCREMENT PRIMARY KEY,
    mailbox_email      VARCHAR(255) NOT NULL,
    actor_email        VARCHAR(255) NOT NULL,
    primary_id         BIGINT NOT NULL,
    secondary_ids_json TEXT NOT NULL,
    primary_name       VARCHAR(255) NOT NULL DEFAULT '',
    merged_count       INT NOT NULL DEFAULT 0,
    snapshot_json      MEDIUMTEXT NOT NULL,
    undone             TINYINT(1) NOT NULL DEFAULT 0,
    undone_at          BIGINT NOT NULL DEFAULT 0,
    created_at         BIGINT NOT NULL,
    expires_at         BIGINT NOT NULL,
    INDEX idx_cmh_mailbox_created (mailbox_email, created_at DESC),
    INDEX idx_cmh_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
