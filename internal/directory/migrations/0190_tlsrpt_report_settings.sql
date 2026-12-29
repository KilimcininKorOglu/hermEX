-- Whether this server sends SMTP TLS-RPT aggregate reports (RFC 8460) to
-- recipient domains publishing _smtp._tls policies, one row. It defaults to on
-- to match prior behavior. The MTA reads it every minute, so a change applies
-- without a restart.
CREATE TABLE IF NOT EXISTS tlsrpt_report_settings (
	id         TINYINT UNSIGNED NOT NULL,
	enabled    TINYINT(1) NOT NULL DEFAULT 1,
	updated_at BIGINT NOT NULL,
	PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
