-- 0172_canned_responses_extended.sql
-- Extend canned responses with scope/owner sharing, default To/Cc/Bcc recipients,
-- team workspace bindings, and reusable binary attachments stored in MariaDB.

ALTER TABLE domain_canned_responses
	ADD COLUMN IF NOT EXISTS scope       VARCHAR(16)   NOT NULL DEFAULT 'domain' AFTER is_html,
	ADD COLUMN IF NOT EXISTS owner_email VARCHAR(255)  NOT NULL DEFAULT '' AFTER scope,
	ADD COLUMN IF NOT EXISTS default_to  VARCHAR(2048) NOT NULL DEFAULT '' AFTER owner_email,
	ADD COLUMN IF NOT EXISTS default_cc  VARCHAR(2048) NOT NULL DEFAULT '' AFTER default_to,
	ADD COLUMN IF NOT EXISTS default_bcc VARCHAR(2048) NOT NULL DEFAULT '';

ALTER TABLE domain_canned_responses
	DROP INDEX IF EXISTS uq_domain_canned_name,
	ADD UNIQUE KEY IF NOT EXISTS uq_domain_canned_owner_name (domain_id, owner_email, name),
	ADD KEY IF NOT EXISTS idx_domain_canned_owner (domain_id, owner_email, scope);

CREATE TABLE IF NOT EXISTS canned_response_teams (
	canned_id    BIGINT UNSIGNED NOT NULL,
	workspace_id VARCHAR(40) NOT NULL,
	PRIMARY KEY (canned_id, workspace_id),
	KEY idx_canned_teams_ws (workspace_id),
	CONSTRAINT fk_canned_teams_canned FOREIGN KEY (canned_id) REFERENCES domain_canned_responses (id) ON DELETE CASCADE,
	CONSTRAINT fk_canned_teams_ws FOREIGN KEY (workspace_id) REFERENCES team_workspaces (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS canned_response_attachments (
	id           BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	canned_id    BIGINT UNSIGNED NOT NULL,
	filename     VARCHAR(255) NOT NULL,
	content_type VARCHAR(127) NOT NULL DEFAULT 'application/octet-stream',
	size_bytes   INT UNSIGNED NOT NULL,
	sha256       CHAR(64) NOT NULL,
	data         MEDIUMBLOB NOT NULL,
	created_at   BIGINT NOT NULL,
	PRIMARY KEY (id),
	KEY idx_canned_att_canned (canned_id),
	CONSTRAINT fk_canned_att_canned FOREIGN KEY (canned_id) REFERENCES domain_canned_responses (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
