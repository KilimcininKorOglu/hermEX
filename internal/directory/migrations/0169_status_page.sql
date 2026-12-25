-- Public status page settings, sanitized component snapshots, and incident/maintenance tracking.
CREATE TABLE IF NOT EXISTS status_page_settings (
    id                      TINYINT UNSIGNED NOT NULL PRIMARY KEY,
    enabled                 TINYINT(1) NOT NULL DEFAULT 1,
    title                   VARCHAR(128) NOT NULL DEFAULT 'Service Status',
    description             VARCHAR(512) NOT NULL DEFAULT 'Current operational status, recent incidents, and scheduled maintenance windows.',
    refresh_seconds         INT UNSIGNED NOT NULL DEFAULT 60,
    auto_incident_enabled   TINYINT(1) NOT NULL DEFAULT 0,
    auto_incident_threshold INT UNSIGNED NOT NULL DEFAULT 3,
    incident_history_days   INT UNSIGNED NOT NULL DEFAULT 30,
    updated_at              BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS status_components (
    slug             VARCHAR(32) CHARACTER SET ascii NOT NULL PRIMARY KEY,
    display_name     VARCHAR(64) NOT NULL,
    targets_csv      VARCHAR(128) CHARACTER SET ascii NOT NULL,
    sort_order       INT NOT NULL DEFAULT 0,
    auto_status      VARCHAR(24) CHARACTER SET ascii NOT NULL DEFAULT 'unknown',
    consecutive_down INT UNSIGNED NOT NULL DEFAULT 0,
    last_checked_at  BIGINT NOT NULL DEFAULT 0,
    updated_at       BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT IGNORE INTO status_components (slug, display_name, targets_csv, sort_order, auto_status) VALUES
    ('smtp',    'SMTP',          'mta',             10, 'unknown'),
    ('imap',    'IMAP',          'imap',            20, 'unknown'),
    ('pop3',    'POP3',          'pop3',            30, 'unknown'),
    ('webmail', 'Webmail',       'webmail,webmail2',40, 'unknown'),
    ('eas-ews', 'EAS / EWS',     'activesync,ews',  50, 'unknown'),
    ('dav',     'CalDAV / CardDAV', 'dav',          60, 'unknown'),
    ('jmap',    'JMAP',          'jmap',            70, 'unknown'),
    ('mapi',    'MAPI / HTTP',   'mapi',            80, 'unknown'),
    ('sieve',   'ManageSieve',   'sieve',           90, 'unknown');

CREATE TABLE IF NOT EXISTS status_incidents (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
    kind            VARCHAR(24) CHARACTER SET ascii NOT NULL DEFAULT 'incident',
    title           VARCHAR(200) NOT NULL,
    status          VARCHAR(24) CHARACTER SET ascii NOT NULL DEFAULT 'investigating',
    impact          VARCHAR(24) CHARACTER SET ascii NOT NULL DEFAULT 'minor',
    components_json VARCHAR(512) CHARACTER SET ascii NOT NULL DEFAULT '[]',
    scheduled_start BIGINT NOT NULL DEFAULT 0,
    scheduled_end   BIGINT NOT NULL DEFAULT 0,
    auto_generated  TINYINT(1) NOT NULL DEFAULT 0,
    auto_component  VARCHAR(32) CHARACTER SET ascii NOT NULL DEFAULT '',
    created_by      VARCHAR(320) NOT NULL DEFAULT '',
    created_at      BIGINT NOT NULL DEFAULT 0,
    updated_at      BIGINT NOT NULL DEFAULT 0,
    resolved_at     BIGINT NOT NULL DEFAULT 0,
    KEY idx_status_inc_kind_status (kind, status),
    KEY idx_status_inc_created (created_at),
    KEY idx_status_inc_auto (auto_generated, auto_component, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS status_incident_updates (
    id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
    incident_id BIGINT UNSIGNED NOT NULL,
    status      VARCHAR(24) CHARACTER SET ascii NOT NULL,
    message     VARCHAR(2000) NOT NULL,
    created_by  VARCHAR(320) NOT NULL DEFAULT '',
    created_at  BIGINT NOT NULL DEFAULT 0,
    KEY idx_status_upd_incident (incident_id, created_at),
    CONSTRAINT status_upd_incident_fk FOREIGN KEY (incident_id)
        REFERENCES status_incidents (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
