CREATE TABLE IF NOT EXISTS user_mcp_settings (
	id                   TINYINT NOT NULL PRIMARY KEY,
	enabled              TINYINT(1) NOT NULL DEFAULT 1,
	allow_send           TINYINT(1) NOT NULL DEFAULT 0,
	allow_shared         TINYINT(1) NOT NULL DEFAULT 1,
	allow_public_folders TINYINT(1) NOT NULL DEFAULT 1,
	rate_limit_per_min   INT NOT NULL DEFAULT 60,
	max_token_ttl_days   INT NOT NULL DEFAULT 90,
	max_body_bytes       INT NOT NULL DEFAULT 65536,
	updated_at           BIGINT NOT NULL DEFAULT 0
);

INSERT IGNORE INTO user_mcp_settings (
	id, enabled, allow_send, allow_shared, allow_public_folders,
	rate_limit_per_min, max_token_ttl_days, max_body_bytes, updated_at
) VALUES (
	1, 1, 0, 1, 1,
	60, 90, 65536, 0
);

CREATE TABLE IF NOT EXISTS user_mcp_tokens (
	id           BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
	user_id      INT UNSIGNED NOT NULL,
	name         VARCHAR(128) NOT NULL,
	token_prefix VARCHAR(24) NOT NULL,
	token_hash   CHAR(64) NOT NULL,
	scopes       TEXT NOT NULL,
	created_at   BIGINT NOT NULL,
	expires_at   BIGINT NOT NULL DEFAULT 0,
	last_used_at BIGINT NOT NULL DEFAULT 0,
	UNIQUE KEY uq_user_mcp_tokens_hash (token_hash),
	KEY idx_user_mcp_tokens_user (user_id),
	CONSTRAINT fk_user_mcp_tokens_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
