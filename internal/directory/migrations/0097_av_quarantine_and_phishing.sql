-- Expand AV quarantine metadata/retention/request-release fields, add per-domain
-- user policy and global quarantine settings, and add centralized phishing /
-- abuse report storage with optional raw message payload.
ALTER TABLE av_quarantine
	ADD COLUMN IF NOT EXISTS size_bytes BIGINT NOT NULL DEFAULT 0,
	ADD COLUMN IF NOT EXISTS expires_at BIGINT NOT NULL DEFAULT 0,
	ADD COLUMN IF NOT EXISTS decided_by VARCHAR(320) NOT NULL DEFAULT '',
	ADD COLUMN IF NOT EXISTS decided_at BIGINT NOT NULL DEFAULT 0,
	ADD COLUMN IF NOT EXISTS decision_reason VARCHAR(512) NOT NULL DEFAULT '',
	ADD COLUMN IF NOT EXISTS release_requested_by VARCHAR(320) NOT NULL DEFAULT '',
	ADD COLUMN IF NOT EXISTS release_requested_at BIGINT NOT NULL DEFAULT 0,
	ADD COLUMN IF NOT EXISTS release_request_reason VARCHAR(512) NOT NULL DEFAULT '',
	ADD COLUMN IF NOT EXISTS release_request_status VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_avq_status_id ON av_quarantine (status, id);
CREATE INDEX IF NOT EXISTS idx_avq_expires ON av_quarantine (expires_at);

ALTER TABLE domains
	ADD COLUMN IF NOT EXISTS av_user_policy VARCHAR(24) CHARACTER SET ascii NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS av_quarantine_settings (
	id                         TINYINT NOT NULL,
	retain_days                INT NOT NULL DEFAULT 30,
	user_av_policy             VARCHAR(24) CHARACTER SET ascii NOT NULL DEFAULT 'request_release',
	phishing_reporting_mailbox VARCHAR(320) NOT NULL DEFAULT '',
	phishing_arf_enabled       TINYINT(1) NOT NULL DEFAULT 1,
	updated_at                 BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT IGNORE INTO av_quarantine_settings
	(id, retain_days, user_av_policy, phishing_reporting_mailbox, phishing_arf_enabled, updated_at)
VALUES (1, 30, 'request_release', '', 1, 0);

CREATE TABLE IF NOT EXISTS phishing_reports (
	id             BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	report_type    VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'phishing',
	reporter       VARCHAR(320) NOT NULL,
	domain_id      INT UNSIGNED NOT NULL DEFAULT 0,
	folder_slug    VARCHAR(64) NOT NULL DEFAULT '',
	source_uid     INT UNSIGNED NOT NULL DEFAULT 0,
	mail_from      VARCHAR(320) NOT NULL DEFAULT '',
	rcpt_to        TEXT NOT NULL,
	subject        VARCHAR(255) NOT NULL DEFAULT '',
	message_id_hdr VARCHAR(512) NOT NULL DEFAULT '',
	sha256         CHAR(64) CHARACTER SET ascii NOT NULL DEFAULT '',
	size_bytes     BIGINT NOT NULL DEFAULT 0,
	comment        VARCHAR(512) NOT NULL DEFAULT '',
	status         VARCHAR(24) CHARACTER SET ascii NOT NULL DEFAULT 'open',
	arf_sent       TINYINT(1) NOT NULL DEFAULT 0,
	arf_target     VARCHAR(320) NOT NULL DEFAULT '',
	created_at     BIGINT NOT NULL,
	decided_by     VARCHAR(320) NOT NULL DEFAULT '',
	decided_at     BIGINT NOT NULL DEFAULT 0,
	decision_note  VARCHAR(512) NOT NULL DEFAULT '',
	PRIMARY KEY (id),
	KEY idx_phish_domain_id (domain_id, id),
	KEY idx_phish_status_id (status, id),
	KEY idx_phish_reporter (reporter(191), id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS phishing_report_payloads (
	report_id  BIGINT UNSIGNED NOT NULL,
	body       LONGBLOB NOT NULL,
	created_at BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (report_id),
	CONSTRAINT fk_phish_payload FOREIGN KEY (report_id)
		REFERENCES phishing_reports (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
