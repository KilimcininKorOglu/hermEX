-- 0177_smtp_connectors.sql
-- Adds unified Exchange-style SMTP connectors (outbound_partner, inbound_partner,
-- direct_send) with mandatory TLS certificate pinning, custom smarthost routing,
-- IP/CIDR and SASL restrictions, and per-connector hourly Direct Send quotas.

CREATE TABLE IF NOT EXISTS smtp_connectors (
	id                      BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
	name                    VARCHAR(128) NOT NULL,
	connector_type          VARCHAR(32) NOT NULL,
	enabled                 TINYINT(1) NOT NULL DEFAULT 1,
	priority                INT NOT NULL DEFAULT 100,
	org_id                  BIGINT NOT NULL DEFAULT 0,
	domain_id               BIGINT NOT NULL DEFAULT 0,
	match_domains_json      TEXT NOT NULL,
	source_cidrs_json       TEXT NOT NULL,
	allowed_senders_json    TEXT NOT NULL,
	allowed_recipients_json TEXT NOT NULL,
	smarthost_host          VARCHAR(255) NOT NULL DEFAULT '',
	smarthost_port          INT NOT NULL DEFAULT 0,
	smarthost_encryption    VARCHAR(16) NOT NULL DEFAULT 'starttls',
	smarthost_username      VARCHAR(255) NOT NULL DEFAULT '',
	smarthost_password      TEXT NOT NULL,
	require_tls             TINYINT(1) NOT NULL DEFAULT 1,
	require_auth            TINYINT(1) NOT NULL DEFAULT 0,
	require_cert            TINYINT(1) NOT NULL DEFAULT 0,
	cert_fingerprints_json  TEXT NOT NULL,
	cert_sans_json          TEXT NOT NULL,
	allow_external_relay    TINYINT(1) NOT NULL DEFAULT 0,
	hourly_quota            INT NOT NULL DEFAULT 0,
	note                    VARCHAR(255) NOT NULL DEFAULT '',
	created_at              BIGINT NOT NULL DEFAULT 0,
	updated_at              BIGINT NOT NULL DEFAULT 0,
	UNIQUE KEY uq_smtp_connector_name (name),
	KEY idx_smtp_connector_type (connector_type, enabled, priority, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS smtp_connector_usage (
	connector_id BIGINT NOT NULL,
	hour_bucket  BIGINT NOT NULL,
	sent_count   INT NOT NULL DEFAULT 0,
	PRIMARY KEY (connector_id, hour_bucket)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
