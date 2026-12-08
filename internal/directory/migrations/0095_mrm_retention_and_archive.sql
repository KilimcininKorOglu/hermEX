ALTER TABLE domains
	ADD COLUMN IF NOT EXISTS default_retention_policy_id BIGINT UNSIGNED NULL DEFAULT NULL;

ALTER TABLE users
	ADD COLUMN IF NOT EXISTS archive_enabled TINYINT(1) NOT NULL DEFAULT 0,
	ADD COLUMN IF NOT EXISTS archive_guid VARCHAR(36) CHARACTER SET ascii NOT NULL DEFAULT '',
	ADD COLUMN IF NOT EXISTS archive_maildir VARCHAR(512) NOT NULL DEFAULT '',
	ADD COLUMN IF NOT EXISTS archive_name VARCHAR(255) NOT NULL DEFAULT '',
	ADD COLUMN IF NOT EXISTS archive_quota_kb BIGINT NOT NULL DEFAULT 52428800,
	ADD COLUMN IF NOT EXISTS retention_policy_id BIGINT UNSIGNED NULL DEFAULT NULL,
	ADD COLUMN IF NOT EXISTS retention_hold TINYINT(1) NOT NULL DEFAULT 0,
	ADD COLUMN IF NOT EXISTS retention_hold_comment VARCHAR(512) NOT NULL DEFAULT '',
	ADD KEY IF NOT EXISTS idx_users_archive_guid (archive_guid),
	ADD KEY IF NOT EXISTS idx_users_retention_policy (retention_policy_id);

CREATE TABLE IF NOT EXISTS retention_tags (
	id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	guid VARCHAR(36) CHARACTER SET ascii NOT NULL,
	name VARCHAR(128) NOT NULL,
	description VARCHAR(512) NOT NULL DEFAULT '',
	tag_type VARCHAR(32) CHARACTER SET ascii NOT NULL,
	category_name VARCHAR(128) NOT NULL DEFAULT '',
	retention_days INT NOT NULL DEFAULT 0,
	action VARCHAR(32) CHARACTER SET ascii NOT NULL,
	is_visible TINYINT(1) NOT NULL DEFAULT 1,
	is_system TINYINT(1) NOT NULL DEFAULT 0,
	created_at BIGINT NOT NULL,
	updated_at BIGINT NOT NULL,
	PRIMARY KEY (id),
	UNIQUE KEY uniq_retention_tag_guid (guid),
	UNIQUE KEY uniq_retention_tag_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS retention_policies (
	id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	name VARCHAR(128) NOT NULL,
	description VARCHAR(512) NOT NULL DEFAULT '',
	is_default_template TINYINT(1) NOT NULL DEFAULT 0,
	created_at BIGINT NOT NULL,
	updated_at BIGINT NOT NULL,
	PRIMARY KEY (id),
	UNIQUE KEY uniq_retention_policy_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS retention_policy_tags (
	policy_id BIGINT UNSIGNED NOT NULL,
	tag_id BIGINT UNSIGNED NOT NULL,
	PRIMARY KEY (policy_id, tag_id),
	CONSTRAINT rpt_policy_fk FOREIGN KEY (policy_id)
		REFERENCES retention_policies (id) ON DELETE CASCADE ON UPDATE CASCADE,
	CONSTRAINT rpt_tag_fk FOREIGN KEY (tag_id)
		REFERENCES retention_tags (id) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS mrm_settings (
	id TINYINT UNSIGNED NOT NULL,
	enabled TINYINT(1) NOT NULL DEFAULT 1,
	interval_minutes INT NOT NULL DEFAULT 60,
	batch_size INT NOT NULL DEFAULT 500,
	dry_run TINYINT(1) NOT NULL DEFAULT 0,
	updated_at BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS mrm_runs (
	id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	node_id INT NOT NULL DEFAULT 0,
	trigger_type VARCHAR(32) CHARACTER SET ascii NOT NULL,
	triggered_by VARCHAR(320) NOT NULL DEFAULT '',
	dry_run TINYINT(1) NOT NULL DEFAULT 0,
	status VARCHAR(32) CHARACTER SET ascii NOT NULL,
	mailboxes_scanned INT NOT NULL DEFAULT 0,
	items_evaluated BIGINT NOT NULL DEFAULT 0,
	items_archived BIGINT NOT NULL DEFAULT 0,
	items_moved_deleted BIGINT NOT NULL DEFAULT 0,
	items_soft_deleted BIGINT NOT NULL DEFAULT 0,
	items_purged BIGINT NOT NULL DEFAULT 0,
	items_held_skipped BIGINT NOT NULL DEFAULT 0,
	error_count INT NOT NULL DEFAULT 0,
	last_error VARCHAR(512) NOT NULL DEFAULT '',
	started_at BIGINT NOT NULL,
	finished_at BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id),
	KEY idx_mrm_runs_started (started_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT IGNORE INTO mrm_settings (id, enabled, interval_minutes, batch_size, dry_run, updated_at)
VALUES (1, 1, 60, 500, 0, UNIX_TIMESTAMP());

INSERT IGNORE INTO retention_tags
	(guid, name, description, tag_type, category_name, retention_days, action, is_visible, is_system, created_at, updated_at)
VALUES
	('2B8F6A10-1001-4E11-8001-000000000001', 'Default 2 Year Move to Archive', 'Move items older than 730 days to Online Archive', 'All', '', 730, 'MoveToArchive', 1, 1, UNIX_TIMESTAMP(), UNIX_TIMESTAMP()),
	('2B8F6A10-1001-4E11-8001-000000000002', '1 Year Delete', 'Personal 1 year delete and allow recovery', 'Personal', '', 365, 'DeleteAndAllowRecovery', 1, 1, UNIX_TIMESTAMP(), UNIX_TIMESTAMP()),
	('2B8F6A10-1001-4E11-8001-000000000003', '5 Year Delete', 'Personal 5 year delete and allow recovery', 'Personal', '', 1825, 'DeleteAndAllowRecovery', 1, 1, UNIX_TIMESTAMP(), UNIX_TIMESTAMP()),
	('2B8F6A10-1001-4E11-8001-000000000004', 'Never Delete', 'Personal never expire tag', 'Personal', '', 0, 'DeleteAndAllowRecovery', 1, 1, UNIX_TIMESTAMP(), UNIX_TIMESTAMP()),
	('2B8F6A10-1001-4E11-8001-000000000005', 'Deleted Items 30 Days', 'Delete items from Deleted Items after 30 days', 'DeletedItems', '', 30, 'DeleteAndAllowRecovery', 1, 1, UNIX_TIMESTAMP(), UNIX_TIMESTAMP()),
	('2B8F6A10-1001-4E11-8001-000000000006', 'Junk Email 30 Days', 'Permanently delete items from Junk Email after 30 days', 'JunkEmail', '', 30, 'PermanentlyDelete', 1, 1, UNIX_TIMESTAMP(), UNIX_TIMESTAMP()),
	('2B8F6A10-1001-4E11-8001-000000000007', 'Personal 1 Year Move to Archive', 'Personal tag moving items to Online Archive after 365 days', 'Personal', '', 365, 'MoveToArchive', 1, 1, UNIX_TIMESTAMP(), UNIX_TIMESTAMP()),
	('2B8F6A10-1001-4E11-8001-000000000008', 'Personal 5 Year Move to Archive', 'Personal tag moving items to Online Archive after 1825 days', 'Personal', '', 1825, 'MoveToArchive', 1, 1, UNIX_TIMESTAMP(), UNIX_TIMESTAMP());

INSERT IGNORE INTO retention_policies (name, description, is_default_template, created_at, updated_at)
VALUES ('Default MRM Policy', 'Exchange-compatible default MRM policy template (assign explicitly per domain or user)', 1, UNIX_TIMESTAMP(), UNIX_TIMESTAMP());

INSERT IGNORE INTO retention_policy_tags (policy_id, tag_id)
SELECT p.id, t.id
  FROM retention_policies p
  JOIN retention_tags t ON t.is_system = 1
 WHERE p.name = 'Default MRM Policy';
