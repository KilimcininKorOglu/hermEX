-- Team workspace bundles: single group identity managing a shared mailbox, calendar, contacts, and tasks.
CREATE TABLE IF NOT EXISTS team_workspaces (
    id              VARCHAR(40) NOT NULL PRIMARY KEY,
    domain_id       BIGINT NOT NULL,
    domain_name     VARCHAR(255) NOT NULL,
    address         VARCHAR(255) NOT NULL,
    name            VARCHAR(128) NOT NULL,
    slug            VARCHAR(64) NOT NULL,
    category        VARCHAR(32) NOT NULL DEFAULT 'project',
    client_name     VARCHAR(128) NOT NULL DEFAULT '',
    description     VARCHAR(512) NOT NULL DEFAULT '',
    status          VARCHAR(24) NOT NULL DEFAULT 'active',
    copy_to_members TINYINT(1) NOT NULL DEFAULT 0,
    member_send_as  TINYINT(1) NOT NULL DEFAULT 1,
    auto_sent_copy  TINYINT(1) NOT NULL DEFAULT 1,
    created_by      VARCHAR(255) NOT NULL DEFAULT '',
    created_at      BIGINT NOT NULL DEFAULT 0,
    updated_at      BIGINT NOT NULL DEFAULT 0,
    archived_at     BIGINT NOT NULL DEFAULT 0,
    UNIQUE KEY uq_tw_address (address),
    UNIQUE KEY uq_tw_domain_slug (domain_name, slug),
    INDEX idx_tw_domain_status (domain_id, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS team_workspace_members (
    workspace_id VARCHAR(40) NOT NULL,
    member_email VARCHAR(255) NOT NULL,
    role         VARCHAR(16) NOT NULL DEFAULT 'member',
    copy_inbox   TINYINT(1) NOT NULL DEFAULT 1,
    added_by     VARCHAR(255) NOT NULL DEFAULT '',
    added_at     BIGINT NOT NULL DEFAULT 0,
    updated_at   BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (workspace_id, member_email),
    INDEX idx_twm_member (member_email),
    CONSTRAINT fk_twm_ws FOREIGN KEY (workspace_id) REFERENCES team_workspaces(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
