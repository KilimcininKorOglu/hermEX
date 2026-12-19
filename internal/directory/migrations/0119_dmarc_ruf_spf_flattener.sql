-- Domain DMARC/ruf policy settings, SPF flattener profiles with drift tracking,
-- and extended RFC 6591 failure report metadata columns.

CREATE TABLE IF NOT EXISTS domain_dmarc_policies (
	domain_id      INT UNSIGNED NOT NULL,
	p              VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'quarantine',
	sp             VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT '',
	pct            TINYINT UNSIGNED NOT NULL DEFAULT 100,
	adkim          CHAR(1) CHARACTER SET ascii NOT NULL DEFAULT 'r',
	aspf           CHAR(1) CHARACTER SET ascii NOT NULL DEFAULT 'r',
	rua_uri        VARCHAR(512) NOT NULL DEFAULT '',
	ruf_enabled    TINYINT(1) NOT NULL DEFAULT 0,
	ruf_uri        VARCHAR(512) NOT NULL DEFAULT '',
	fo             VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT '1',
	redact_ruf_pii TINYINT(1) NOT NULL DEFAULT 1,
	updated_at     BIGINT NOT NULL DEFAULT 0,
	updated_by     VARCHAR(320) NOT NULL DEFAULT '',
	PRIMARY KEY (domain_id),
	CONSTRAINT fk_dmarc_pol_domain FOREIGN KEY (domain_id) REFERENCES domains (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS domain_spf_flattener (
	domain_id          INT UNSIGNED NOT NULL,
	enabled            TINYINT(1) NOT NULL DEFAULT 0,
	source_record      VARCHAR(2048) NOT NULL DEFAULT '',
	flattened_record   MEDIUMTEXT NOT NULL,
	chunks_json        MEDIUMTEXT NOT NULL,
	lookup_count       INT UNSIGNED NOT NULL DEFAULT 0,
	void_lookup_count  INT UNSIGNED NOT NULL DEFAULT 0,
	ip_hash            CHAR(64) CHARACTER SET ascii NOT NULL DEFAULT '',
	drift_detected     TINYINT(1) NOT NULL DEFAULT 0,
	drift_detected_at  BIGINT NOT NULL DEFAULT 0,
	refresh_interval_s INT UNSIGNED NOT NULL DEFAULT 3600,
	last_checked_at    BIGINT NOT NULL DEFAULT 0,
	last_error         VARCHAR(512) NOT NULL DEFAULT '',
	updated_at         BIGINT NOT NULL DEFAULT 0,
	updated_by         VARCHAR(320) NOT NULL DEFAULT '',
	PRIMARY KEY (domain_id),
	KEY idx_spf_flat_due (enabled, last_checked_at),
	CONSTRAINT fk_spf_flat_domain FOREIGN KEY (domain_id) REFERENCES domains (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

ALTER TABLE dmarc_failure_reports
	ADD COLUMN IF NOT EXISTS identity_alignment VARCHAR(32) NOT NULL DEFAULT '',
	ADD COLUMN IF NOT EXISTS user_agent         VARCHAR(255) NOT NULL DEFAULT '';
