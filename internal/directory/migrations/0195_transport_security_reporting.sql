-- HTTP/3 (QUIC), TLS ECH (RFC 9849) keys, and CSP/NEL browser security reporting.
CREATE TABLE IF NOT EXISTS transport_security_settings (
	id                    TINYINT UNSIGNED NOT NULL,
	http3_enabled         TINYINT(1) NOT NULL DEFAULT 0,
	ech_enabled           TINYINT(1) NOT NULL DEFAULT 0,
	ech_public_name       VARCHAR(255) NOT NULL DEFAULT '',
	ech_active_config_id  INT NOT NULL DEFAULT 0,
	csp_report_enabled    TINYINT(1) NOT NULL DEFAULT 1,
	nel_enabled           TINYINT(1) NOT NULL DEFAULT 1,
	nel_max_age           INT NOT NULL DEFAULT 86400,
	nel_success_fraction  DOUBLE NOT NULL DEFAULT 0,
	nel_failure_fraction  DOUBLE NOT NULL DEFAULT 1.0,
	report_retention_days INT NOT NULL DEFAULT 30,
	updated_at            BIGINT NOT NULL,
	PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS ech_keys (
	id              BIGINT AUTO_INCREMENT PRIMARY KEY,
	config_id       TINYINT UNSIGNED NOT NULL,
	public_name     VARCHAR(255) NOT NULL,
	kem_id          SMALLINT UNSIGNED NOT NULL,
	config_list_b64 TEXT NOT NULL,
	private_key_enc TEXT NOT NULL,
	status          VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'active',
	send_as_retry   TINYINT(1) NOT NULL DEFAULT 1,
	created_at      BIGINT NOT NULL,
	rotated_at      BIGINT DEFAULT NULL,
	INDEX idx_ech_status (status, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS browser_security_reports (
	id                  BIGINT AUTO_INCREMENT PRIMARY KEY,
	kind                VARCHAR(8) CHARACTER SET ascii NOT NULL,
	host                VARCHAR(255) NOT NULL,
	document_uri        VARCHAR(512) NOT NULL DEFAULT '',
	blocked_uri         VARCHAR(512) NOT NULL DEFAULT '',
	effective_directive VARCHAR(128) NOT NULL DEFAULT '',
	disposition         VARCHAR(32) NOT NULL DEFAULT '',
	nel_type            VARCHAR(128) NOT NULL DEFAULT '',
	status_code         INT NOT NULL DEFAULT 0,
	user_agent          VARCHAR(255) NOT NULL DEFAULT '',
	client_prefix       VARCHAR(64) NOT NULL DEFAULT '',
	raw_json            TEXT NOT NULL,
	created_at          BIGINT NOT NULL,
	INDEX idx_bsr_kind_created (kind, created_at),
	INDEX idx_bsr_created (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;