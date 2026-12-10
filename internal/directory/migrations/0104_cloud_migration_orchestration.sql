-- 0104_cloud_migration_orchestration.sql
-- Cloud mailbox migration endpoints (IMAP XOAUTH2/OAUTHBEARER, M365 Graph,
-- Exchange EWS, Google Workspace), batch orchestration, incremental delta-sync
-- watermarks/reports, planned cutover scheduling, and source->destination item mapping.

CREATE TABLE IF NOT EXISTS migration_endpoints (
	id                       INT UNSIGNED NOT NULL AUTO_INCREMENT,
	name                     VARCHAR(128) NOT NULL,
	provider                 VARCHAR(32) CHARACTER SET ascii NOT NULL,
	domain_id                BIGINT NOT NULL DEFAULT 0,
	host                     VARCHAR(255) CHARACTER SET ascii NOT NULL DEFAULT '',
	port                     INT NOT NULL DEFAULT 0,
	tls_mode                 VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'ssl',
	verify_tls               TINYINT(1) NOT NULL DEFAULT 1,
	endpoint_url             VARCHAR(1024) NOT NULL DEFAULT '',
	tenant_id                VARCHAR(255) NOT NULL DEFAULT '',
	client_id                VARCHAR(255) NOT NULL DEFAULT '',
	client_secret_enc        TEXT,
	token_url                VARCHAR(1024) NOT NULL DEFAULT '',
	scopes                   VARCHAR(1024) NOT NULL DEFAULT '',
	auth_mode                VARCHAR(32) CHARACTER SET ascii NOT NULL DEFAULT 'client_credentials',
	service_account_json_enc MEDIUMTEXT,
	service_account_email    VARCHAR(320) NOT NULL DEFAULT '',
	username                 VARCHAR(320) NOT NULL DEFAULT '',
	password_enc             VARCHAR(1024) NOT NULL DEFAULT '',
	options_json             TEXT,
	enabled                  TINYINT(1) NOT NULL DEFAULT 1,
	created_by               VARCHAR(320) CHARACTER SET ascii NOT NULL DEFAULT '',
	created_at               BIGINT NOT NULL,
	updated_at               BIGINT NOT NULL,
	PRIMARY KEY (id),
	UNIQUE KEY uq_mig_ep_domain_name (domain_id, name),
	KEY idx_mig_ep_provider (provider, domain_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS migration_batches (
	id                    INT UNSIGNED NOT NULL AUTO_INCREMENT,
	name                  VARCHAR(128) NOT NULL,
	endpoint_id           BIGINT NOT NULL,
	domain_id             BIGINT NOT NULL DEFAULT 0,
	status                VARCHAR(24) CHARACTER SET ascii NOT NULL DEFAULT 'pending',
	sync_interval_minutes INT NOT NULL DEFAULT 0,
	cutover_at            BIGINT NOT NULL DEFAULT 0,
	auto_cutover          TINYINT(1) NOT NULL DEFAULT 0,
	sync_mail             TINYINT(1) NOT NULL DEFAULT 1,
	sync_calendar         TINYINT(1) NOT NULL DEFAULT 1,
	sync_contacts         TINYINT(1) NOT NULL DEFAULT 1,
	sync_tasks            TINYINT(1) NOT NULL DEFAULT 1,
	sync_rules            TINYINT(1) NOT NULL DEFAULT 1,
	sync_permissions      TINYINT(1) NOT NULL DEFAULT 1,
	sync_public_folders   TINYINT(1) NOT NULL DEFAULT 0,
	mirror_deletes        TINYINT(1) NOT NULL DEFAULT 0,
	update_existing       TINYINT(1) NOT NULL DEFAULT 1,
	dry_run               TINYINT(1) NOT NULL DEFAULT 0,
	last_sync_at          BIGINT NOT NULL DEFAULT 0,
	next_sync_at          BIGINT NOT NULL DEFAULT 0,
	completed_at          BIGINT NOT NULL DEFAULT 0,
	error_summary         VARCHAR(1024) NOT NULL DEFAULT '',
	created_by            VARCHAR(320) CHARACTER SET ascii NOT NULL DEFAULT '',
	created_at            BIGINT NOT NULL,
	updated_at            BIGINT NOT NULL,
	PRIMARY KEY (id),
	KEY idx_mig_batch_domain (domain_id, status),
	KEY idx_mig_batch_ep (endpoint_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

ALTER TABLE migration_jobs
	ADD COLUMN IF NOT EXISTS endpoint_id BIGINT NOT NULL DEFAULT 0 AFTER domain_id,
	ADD COLUMN IF NOT EXISTS batch_id BIGINT NOT NULL DEFAULT 0 AFTER endpoint_id,
	ADD COLUMN IF NOT EXISTS auth_mode VARCHAR(24) CHARACTER SET ascii NOT NULL DEFAULT 'password' AFTER source_pass_enc,
	ADD COLUMN IF NOT EXISTS oauth_token_enc TEXT AFTER auth_mode,
	ADD COLUMN IF NOT EXISTS phase VARCHAR(24) CHARACTER SET ascii NOT NULL DEFAULT 'initial' AFTER status,
	ADD COLUMN IF NOT EXISTS sync_interval_minutes INT NOT NULL DEFAULT 0 AFTER options_json,
	ADD COLUMN IF NOT EXISTS next_sync_at BIGINT NOT NULL DEFAULT 0 AFTER sync_interval_minutes,
	ADD COLUMN IF NOT EXISTS last_sync_at BIGINT NOT NULL DEFAULT 0 AFTER next_sync_at,
	ADD COLUMN IF NOT EXISTS cutover_at BIGINT NOT NULL DEFAULT 0 AFTER last_sync_at,
	ADD COLUMN IF NOT EXISTS watermark_json MEDIUMTEXT AFTER cutover_at,
	ADD COLUMN IF NOT EXISTS report_json MEDIUMTEXT AFTER watermark_json;

ALTER TABLE migration_jobs
	ADD KEY IF NOT EXISTS idx_mig_batch (batch_id, status),
	ADD KEY IF NOT EXISTS idx_mig_next_sync (status, next_sync_at, cutover_at);

CREATE TABLE IF NOT EXISTS migration_item_map (
	job_id         INT UNSIGNED NOT NULL,
	item_kind      VARCHAR(24) CHARACTER SET ascii NOT NULL,
	source_id_hash CHAR(64) CHARACTER SET ascii NOT NULL,
	source_id      VARCHAR(512) NOT NULL DEFAULT '',
	folder_id      BIGINT NOT NULL DEFAULT 0,
	dest_object_id BIGINT NOT NULL DEFAULT 0,
	updated_at     BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (job_id, item_kind, source_id_hash),
	KEY idx_mig_item_job_kind (job_id, item_kind)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
