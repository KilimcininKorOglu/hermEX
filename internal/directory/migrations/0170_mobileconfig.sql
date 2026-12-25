-- Per-domain Apple .mobileconfig toggle (default enabled) and global signing policy.

ALTER TABLE domains
    ADD COLUMN IF NOT EXISTS mobileconfig_enabled TINYINT(1) NOT NULL DEFAULT 1;

CREATE TABLE IF NOT EXISTS mobileconfig_settings (
    id TINYINT PRIMARY KEY,
    allow_unsigned TINYINT(1) NOT NULL DEFAULT 0,
    updated_at BIGINT NOT NULL
);

INSERT IGNORE INTO mobileconfig_settings (id, allow_unsigned, updated_at)
VALUES (1, 0, 0);
