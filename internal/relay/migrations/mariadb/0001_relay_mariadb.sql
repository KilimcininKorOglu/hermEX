-- Outbound relay spool, TLS-RPT/DMARC aggregate counters, and MTA-STS policy cache
-- in MariaDB. Multiple MTA instances consume the shared queue safely with
-- SELECT ... FOR UPDATE SKIP LOCKED.

CREATE TABLE IF NOT EXISTS relay_messages (
	id            BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
	envelope_from VARCHAR(320) NOT NULL,
	body          LONGBLOB     NOT NULL,
	enqueued_at   BIGINT       NOT NULL,
	ret           VARCHAR(16)  NOT NULL DEFAULT '',
	envid         VARCHAR(255) NOT NULL DEFAULT ''
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS relay_recipients (
	id               BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
	message_id       BIGINT UNSIGNED NOT NULL,
	recipient        VARCHAR(320) NOT NULL,
	attempts         INT          NOT NULL DEFAULT 0,
	next_attempt     BIGINT       NOT NULL,
	last_error       TEXT         NOT NULL DEFAULT (''),
	notify           VARCHAR(64)  NOT NULL DEFAULT '',
	orcpt            VARCHAR(320) NOT NULL DEFAULT '',
	delivery_started BIGINT       NOT NULL DEFAULT 0,
	delivered        TINYINT(1)   NOT NULL DEFAULT 0,
	held             TINYINT(1)   NOT NULL DEFAULT 0,
	KEY idx_relay_recipients_claim (held, delivered, delivery_started, next_attempt, id),
	KEY idx_relay_recipients_msg (message_id),
	CONSTRAINT fk_relay_recipients_message
		FOREIGN KEY (message_id) REFERENCES relay_messages(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS relay_tlsrpt_counters (
	report_day    CHAR(10)     NOT NULL,
	policy_domain VARCHAR(255) NOT NULL,
	policy_type   VARCHAR(32)  NOT NULL,
	mx_host       VARCHAR(255) NOT NULL,
	result_type   VARCHAR(64)  NOT NULL DEFAULT '',
	sessions      INT          NOT NULL DEFAULT 0,
	PRIMARY KEY (report_day, policy_domain, policy_type, mx_host, result_type)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS relay_tlsrpt_reports_sent (
	report_day    CHAR(10)     NOT NULL,
	policy_domain VARCHAR(255) NOT NULL,
	sent_at       BIGINT       NOT NULL DEFAULT 0,
	PRIMARY KEY (report_day, policy_domain)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS relay_dmarc_counters (
	report_day    CHAR(10)     NOT NULL,
	policy_domain VARCHAR(255) NOT NULL,
	key_hash      CHAR(64)     NOT NULL,
	source_ip     VARCHAR(64)  NOT NULL,
	envelope_from VARCHAR(255) NOT NULL DEFAULT '',
	dkim_eval     VARCHAR(16)  NOT NULL,
	spf_eval      VARCHAR(16)  NOT NULL,
	disposition   VARCHAR(16)  NOT NULL,
	dkim_results  TEXT         NOT NULL,
	spf_results   TEXT         NOT NULL,
	messages      INT          NOT NULL DEFAULT 0,
	PRIMARY KEY (report_day, policy_domain, key_hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS relay_dmarc_reports_sent (
	report_day    CHAR(10)     NOT NULL,
	policy_domain VARCHAR(255) NOT NULL,
	sent_at       BIGINT       NOT NULL DEFAULT 0,
	PRIMARY KEY (report_day, policy_domain)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS relay_mtasts_cache (
	domain  VARCHAR(255) NOT NULL PRIMARY KEY,
	body    MEDIUMTEXT   NOT NULL,
	expires BIGINT       NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
