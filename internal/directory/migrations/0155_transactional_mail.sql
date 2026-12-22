CREATE TABLE IF NOT EXISTS transactional_api_keys (
	id                   BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	name                 VARCHAR(128) NOT NULL,
	key_prefix           VARCHAR(16) CHARACTER SET ascii NOT NULL,
	key_hash             CHAR(64) CHARACTER SET ascii NOT NULL,
	scope_type           VARCHAR(16) CHARACTER SET ascii NOT NULL,
	scope_id             BIGINT UNSIGNED NOT NULL,
	allowed_senders_json TEXT NOT NULL,
	hourly_quota         INT NOT NULL DEFAULT 100,
	default_priority     TINYINT NOT NULL DEFAULT 0,
	enabled              TINYINT(1) NOT NULL DEFAULT 1,
	created_by           VARCHAR(320) CHARACTER SET ascii NOT NULL DEFAULT '',
	created_at           BIGINT NOT NULL,
	updated_at           BIGINT NOT NULL DEFAULT 0,
	expires_at           BIGINT NOT NULL DEFAULT 0,
	last_used_at         BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id),
	UNIQUE KEY uq_tx_keys_hash (key_hash),
	KEY idx_tx_keys_scope (scope_type, scope_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS transactional_key_usage (
	key_id      BIGINT UNSIGNED NOT NULL,
	hour_bucket BIGINT NOT NULL,
	sent_count  INT NOT NULL DEFAULT 0,
	PRIMARY KEY (key_id, hour_bucket),
	KEY idx_tx_usage_bucket (hour_bucket),
	CONSTRAINT fk_tx_usage_key FOREIGN KEY (key_id) REFERENCES transactional_api_keys(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS transactional_idempotency (
	key_id          BIGINT UNSIGNED NOT NULL,
	idem_key        VARCHAR(128) CHARACTER SET ascii NOT NULL,
	message_id      VARCHAR(255) NOT NULL DEFAULT '',
	recipient_count INT NOT NULL DEFAULT 0,
	created_at      BIGINT NOT NULL,
	PRIMARY KEY (key_id, idem_key),
	KEY idx_tx_idem_created (created_at),
	CONSTRAINT fk_tx_idem_key FOREIGN KEY (key_id) REFERENCES transactional_api_keys(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
