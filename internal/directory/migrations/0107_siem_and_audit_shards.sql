-- Sharded audit chain heads (eliminates global single-row audit_settings lock)
-- and real-time SIEM streaming sink configuration.

ALTER TABLE audit_events
    ADD COLUMN IF NOT EXISTS chain_id SMALLINT NOT NULL DEFAULT 0,
    ADD INDEX IF NOT EXISTS idx_audit_chain_id (chain_id, id);

CREATE TABLE IF NOT EXISTS audit_chain_heads (
    chain_id           SMALLINT NOT NULL PRIMARY KEY,
    tail_id            BIGINT NOT NULL DEFAULT 0,
    tail_hash          CHAR(64) CHARACTER SET ascii NOT NULL DEFAULT '',
    pruned_through_id  BIGINT NOT NULL DEFAULT 0,
    pruned_anchor_hash CHAR(64) CHARACTER SET ascii NOT NULL DEFAULT '',
    updated_at         BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT IGNORE INTO audit_chain_heads (chain_id, tail_id, tail_hash, pruned_through_id, pruned_anchor_hash, updated_at)
SELECT 0,
       COALESCE((SELECT id FROM audit_events WHERE chain_id = 0 ORDER BY id DESC LIMIT 1), 0),
       COALESCE((SELECT event_hash FROM audit_events WHERE chain_id = 0 ORDER BY id DESC LIMIT 1), ''),
       COALESCE(pruned_through_id, 0),
       COALESCE(pruned_anchor_hash, ''),
       COALESCE(updated_at, 0)
FROM audit_settings WHERE id = 1;

INSERT IGNORE INTO audit_chain_heads (chain_id) VALUES (0);

CREATE TABLE IF NOT EXISTS siem_sinks (
    id                   BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    name                 VARCHAR(128) NOT NULL,
    kind                 VARCHAR(24) NOT NULL,
    format               VARCHAR(16) NOT NULL,
    endpoint             VARCHAR(1024) NOT NULL,
    framing              VARCHAR(24) NOT NULL DEFAULT 'octet_counting',
    facility             SMALLINT NOT NULL DEFAULT 13,
    app_name             VARCHAR(48) NOT NULL DEFAULT 'hermEX',
    hec_token_enc        TEXT NOT NULL,
    hec_index            VARCHAR(128) NOT NULL DEFAULT '',
    hec_source           VARCHAR(128) NOT NULL DEFAULT 'hermex:audit',
    hec_sourcetype       VARCHAR(128) NOT NULL DEFAULT 'hermex:audit',
    ca_cert_pem          TEXT NOT NULL,
    client_cert_pem      TEXT NOT NULL,
    client_key_enc       TEXT NOT NULL,
    insecure_skip_verify TINYINT(1) NOT NULL DEFAULT 0,
    allow_internal       TINYINT(1) NOT NULL DEFAULT 0,
    sources_json         TEXT NOT NULL,
    categories_json      TEXT NOT NULL,
    outcomes_json        TEXT NOT NULL,
    batch_size           INT NOT NULL DEFAULT 100,
    enabled              TINYINT(1) NOT NULL DEFAULT 1,
    paused               TINYINT(1) NOT NULL DEFAULT 0,
    paused_reason        VARCHAR(255) NOT NULL DEFAULT '',
    last_sent_audit_id   BIGINT NOT NULL DEFAULT 0,
    pending_gaps_json    TEXT NOT NULL,
    consecutive_fails    INT NOT NULL DEFAULT 0,
    next_attempt_at      BIGINT NOT NULL DEFAULT 0,
    events_sent          BIGINT NOT NULL DEFAULT 0,
    last_sent_at         BIGINT NOT NULL DEFAULT 0,
    last_error           VARCHAR(512) NOT NULL DEFAULT '',
    created_at           BIGINT NOT NULL DEFAULT 0,
    updated_at           BIGINT NOT NULL DEFAULT 0,
    UNIQUE KEY uq_siem_sinks_name (name),
    KEY idx_siem_sinks_due (enabled, paused, next_attempt_at, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
