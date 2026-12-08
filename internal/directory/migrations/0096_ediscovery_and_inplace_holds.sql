CREATE TABLE IF NOT EXISTS ediscovery_cases (
	id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	name VARCHAR(128) NOT NULL,
	case_number VARCHAR(64) NOT NULL DEFAULT '',
	description VARCHAR(1024) NOT NULL DEFAULT '',
	status VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'active',
	created_by VARCHAR(320) NOT NULL DEFAULT '',
	closed_by VARCHAR(320) NOT NULL DEFAULT '',
	closed_at BIGINT NOT NULL DEFAULT 0,
	created_at BIGINT NOT NULL,
	updated_at BIGINT NOT NULL,
	PRIMARY KEY (id),
	UNIQUE KEY uniq_edisc_case_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS ediscovery_case_custodians (
	id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	case_id BIGINT UNSIGNED NOT NULL,
	target_type VARCHAR(16) CHARACTER SET ascii NOT NULL,
	target_id BIGINT NOT NULL DEFAULT 0,
	target_label VARCHAR(320) NOT NULL,
	notes VARCHAR(512) NOT NULL DEFAULT '',
	added_by VARCHAR(320) NOT NULL DEFAULT '',
	created_at BIGINT NOT NULL,
	PRIMARY KEY (id),
	UNIQUE KEY uniq_edisc_case_custodian (case_id, target_type, target_label),
	KEY idx_edisc_cust_case (case_id),
	CONSTRAINT fk_edisc_cust_case FOREIGN KEY (case_id)
		REFERENCES ediscovery_cases (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS ediscovery_holds (
	id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	hold_guid VARCHAR(64) CHARACTER SET ascii NOT NULL,
	case_id BIGINT UNSIGNED NULL DEFAULT NULL,
	name VARCHAR(128) NOT NULL,
	query TEXT NOT NULL,
	item_hold_period_days INT NOT NULL DEFAULT 0,
	enabled TINYINT(1) NOT NULL DEFAULT 1,
	expires_at BIGINT NOT NULL DEFAULT 0,
	include_public_folders TINYINT(1) NOT NULL DEFAULT 0,
	comment VARCHAR(512) NOT NULL DEFAULT '',
	created_by VARCHAR(320) NOT NULL DEFAULT '',
	created_at BIGINT NOT NULL,
	updated_at BIGINT NOT NULL,
	PRIMARY KEY (id),
	UNIQUE KEY uniq_edisc_hold_guid (hold_guid),
	UNIQUE KEY uniq_edisc_hold_name (name),
	KEY idx_edisc_hold_case (case_id),
	CONSTRAINT fk_edisc_hold_case FOREIGN KEY (case_id)
		REFERENCES ediscovery_cases (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS ediscovery_hold_targets (
	id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	hold_id BIGINT UNSIGNED NOT NULL,
	target_type VARCHAR(16) CHARACTER SET ascii NOT NULL,
	target_id BIGINT NOT NULL DEFAULT 0,
	target_label VARCHAR(320) NOT NULL,
	PRIMARY KEY (id),
	UNIQUE KEY uniq_edisc_hold_target (hold_id, target_type, target_label),
	KEY idx_edisc_hold_tgt_lookup (target_type, target_id),
	CONSTRAINT fk_edisc_tgt_hold FOREIGN KEY (hold_id)
		REFERENCES ediscovery_holds (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS ediscovery_searches (
	id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	search_guid VARCHAR(64) CHARACTER SET ascii NOT NULL,
	case_id BIGINT UNSIGNED NULL DEFAULT NULL,
	name VARCHAR(128) NOT NULL,
	query TEXT NOT NULL,
	scope_type VARCHAR(32) CHARACTER SET ascii NOT NULL,
	scope_targets_json TEXT NOT NULL,
	include_primary TINYINT(1) NOT NULL DEFAULT 1,
	include_archive TINYINT(1) NOT NULL DEFAULT 1,
	include_public_folders TINYINT(1) NOT NULL DEFAULT 0,
	include_recoverable TINYINT(1) NOT NULL DEFAULT 1,
	include_versions TINYINT(1) NOT NULL DEFAULT 1,
	estimate_only TINYINT(1) NOT NULL DEFAULT 0,
	deduplicate TINYINT(1) NOT NULL DEFAULT 0,
	status VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'pending',
	mailboxes_total INT NOT NULL DEFAULT 0,
	mailboxes_done INT NOT NULL DEFAULT 0,
	item_count BIGINT NOT NULL DEFAULT 0,
	unique_item_count BIGINT NOT NULL DEFAULT 0,
	total_bytes BIGINT NOT NULL DEFAULT 0,
	unindexed_count BIGINT NOT NULL DEFAULT 0,
	results_json MEDIUMTEXT NOT NULL,
	error_summary VARCHAR(512) NOT NULL DEFAULT '',
	worker_node_id INT NOT NULL DEFAULT 0,
	created_by VARCHAR(320) NOT NULL DEFAULT '',
	created_at BIGINT NOT NULL,
	updated_at BIGINT NOT NULL,
	started_at BIGINT NOT NULL DEFAULT 0,
	finished_at BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id),
	UNIQUE KEY uniq_edisc_search_guid (search_guid),
	KEY idx_edisc_search_case (case_id),
	KEY idx_edisc_search_status (status, id),
	CONSTRAINT fk_edisc_search_case FOREIGN KEY (case_id)
		REFERENCES ediscovery_cases (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS ediscovery_exports (
	id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	export_guid VARCHAR(64) CHARACTER SET ascii NOT NULL,
	case_id BIGINT UNSIGNED NULL DEFAULT NULL,
	search_id BIGINT UNSIGNED NOT NULL,
	name VARCHAR(128) NOT NULL,
	format VARCHAR(32) CHARACTER SET ascii NOT NULL,
	deduplicate TINYINT(1) NOT NULL DEFAULT 0,
	include_unindexed TINYINT(1) NOT NULL DEFAULT 1,
	pst_split_mb INT NOT NULL DEFAULT 10240,
	status VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'pending',
	items_total BIGINT NOT NULL DEFAULT 0,
	items_exported BIGINT NOT NULL DEFAULT 0,
	bytes_exported BIGINT NOT NULL DEFAULT 0,
	artifact_path VARCHAR(512) NOT NULL DEFAULT '',
	package_sha256 VARCHAR(64) CHARACTER SET ascii NOT NULL DEFAULT '',
	package_size BIGINT NOT NULL DEFAULT 0,
	manifest_json MEDIUMTEXT NOT NULL,
	worker_node_id INT NOT NULL DEFAULT 0,
	error_summary VARCHAR(512) NOT NULL DEFAULT '',
	created_by VARCHAR(320) NOT NULL DEFAULT '',
	expires_at BIGINT NOT NULL DEFAULT 0,
	created_at BIGINT NOT NULL,
	updated_at BIGINT NOT NULL,
	started_at BIGINT NOT NULL DEFAULT 0,
	finished_at BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id),
	UNIQUE KEY uniq_edisc_export_guid (export_guid),
	KEY idx_edisc_export_case (case_id),
	KEY idx_edisc_export_search (search_id),
	KEY idx_edisc_export_status (status, id),
	CONSTRAINT fk_edisc_export_case FOREIGN KEY (case_id)
		REFERENCES ediscovery_cases (id) ON DELETE CASCADE,
	CONSTRAINT fk_edisc_export_search FOREIGN KEY (search_id)
		REFERENCES ediscovery_searches (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS ediscovery_settings (
	id TINYINT UNSIGNED NOT NULL,
	export_ttl_hours INT NOT NULL DEFAULT 168,
	max_concurrent_jobs INT NOT NULL DEFAULT 2,
	max_export_size_mb BIGINT NOT NULL DEFAULT 51200,
	default_pst_split_mb INT NOT NULL DEFAULT 10240,
	max_search_mailboxes INT NOT NULL DEFAULT 500,
	updated_at BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT IGNORE INTO ediscovery_settings
	(id, export_ttl_hours, max_concurrent_jobs, max_export_size_mb, default_pst_split_mb, max_search_mailboxes, updated_at)
VALUES (1, 168, 2, 51200, 10240, 500, UNIX_TIMESTAMP());
