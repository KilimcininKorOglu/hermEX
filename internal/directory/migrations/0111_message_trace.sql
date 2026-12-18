-- End-to-end message trace and delivery timeline tables.

CREATE TABLE IF NOT EXISTS message_traces (
	id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	trace_id            VARCHAR(64) CHARACTER SET ascii NOT NULL,
	message_id          VARCHAR(255) CHARACTER SET ascii NOT NULL DEFAULT '',
	direction           VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'inbound',
	source              VARCHAR(32) CHARACTER SET ascii NOT NULL DEFAULT 'smtp',
	sender              VARCHAR(320) NOT NULL DEFAULT '',
	sender_domain_id    BIGINT UNSIGNED NOT NULL DEFAULT 0,
	recipient           VARCHAR(320) NOT NULL DEFAULT '',
	recipient_domain_id BIGINT UNSIGNED NOT NULL DEFAULT 0,
	subject             VARCHAR(256) NOT NULL DEFAULT '',
	size_bytes          BIGINT UNSIGNED NOT NULL DEFAULT 0,
	remote_ip           VARCHAR(64) CHARACTER SET ascii NOT NULL DEFAULT '',
	tls_version         VARCHAR(32) CHARACTER SET ascii NOT NULL DEFAULT '',
	tls_cipher          VARCHAR(128) CHARACTER SET ascii NOT NULL DEFAULT '',
	spam_score          INT NOT NULL DEFAULT 0,
	spam_verdict        VARCHAR(32) CHARACTER SET ascii NOT NULL DEFAULT '',
	av_verdict          VARCHAR(32) CHARACTER SET ascii NOT NULL DEFAULT '',
	status              VARCHAR(32) CHARACTER SET ascii NOT NULL DEFAULT 'received',
	status_detail       VARCHAR(512) NOT NULL DEFAULT '',
	started_at          BIGINT NOT NULL,
	updated_at          BIGINT NOT NULL,
	PRIMARY KEY (id),
	UNIQUE KEY uq_message_traces_trace_id (trace_id),
	KEY idx_message_traces_started (started_at),
	KEY idx_message_traces_msgid (message_id),
	KEY idx_message_traces_sender (sender(191)),
	KEY idx_message_traces_recipient (recipient(191)),
	KEY idx_message_traces_status (status),
	KEY idx_message_traces_sdom (sender_domain_id, started_at),
	KEY idx_message_traces_rdom (recipient_domain_id, started_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS message_trace_events (
	id           BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	trace_id     VARCHAR(64) CHARACTER SET ascii NOT NULL,
	seq          INT UNSIGNED NOT NULL DEFAULT 0,
	stage        VARCHAR(32) CHARACTER SET ascii NOT NULL,
	status       VARCHAR(32) CHARACTER SET ascii NOT NULL,
	node_id      INT NOT NULL DEFAULT 0,
	remote_host  VARCHAR(255) CHARACTER SET ascii NOT NULL DEFAULT '',
	remote_ip    VARCHAR(64) CHARACTER SET ascii NOT NULL DEFAULT '',
	egress_ip    VARCHAR(64) CHARACTER SET ascii NOT NULL DEFAULT '',
	tls_version  VARCHAR(32) CHARACTER SET ascii NOT NULL DEFAULT '',
	tls_cipher   VARCHAR(128) CHARACTER SET ascii NOT NULL DEFAULT '',
	tls_policy   VARCHAR(32) CHARACTER SET ascii NOT NULL DEFAULT '',
	smtp_code    INT NOT NULL DEFAULT 0,
	summary      VARCHAR(512) NOT NULL DEFAULT '',
	details_json TEXT NOT NULL,
	occurred_at  BIGINT NOT NULL,
	PRIMARY KEY (id),
	KEY idx_mte_trace_id (trace_id, occurred_at, id),
	KEY idx_mte_occurred (occurred_at),
	CONSTRAINT mte_trace_fk FOREIGN KEY (trace_id)
		REFERENCES message_traces (trace_id) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS message_trace_settings (
	id             TINYINT UNSIGNED NOT NULL,
	enabled        TINYINT(1) NOT NULL DEFAULT 1,
	retention_days INT NOT NULL DEFAULT 30,
	updated_at     BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
