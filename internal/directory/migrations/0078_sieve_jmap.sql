-- 0078_sieve_jmap.sql
-- Global Sieve and JMAP protocol limits, per-domain Sieve/Inbox rule ordering
-- override, JMAP RFC 8620 PushSubscription state, and Sieve/JMAP privilege bits.

ALTER TABLE domains ADD COLUMN IF NOT EXISTS sieve_rule_mode VARCHAR(16) NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS sieve_settings (
	id               INT NOT NULL PRIMARY KEY,
	rule_mode        VARCHAR(16) NOT NULL DEFAULT 'sieve_first',
	max_script_bytes BIGINT NOT NULL DEFAULT 65536,
	max_scripts      INT NOT NULL DEFAULT 20,
	max_actions      INT NOT NULL DEFAULT 32,
	max_redirects    INT NOT NULL DEFAULT 4,
	updated_at       BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS jmap_settings (
	id                      INT NOT NULL PRIMARY KEY,
	max_request_bytes       BIGINT NOT NULL DEFAULT 10485760,
	max_upload_bytes        BIGINT NOT NULL DEFAULT 52428800,
	max_concurrent_requests INT NOT NULL DEFAULT 4,
	max_calls_in_request    INT NOT NULL DEFAULT 16,
	max_objects_in_get      INT NOT NULL DEFAULT 500,
	max_objects_in_set      INT NOT NULL DEFAULT 500,
	updated_at              BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS jmap_push_subscriptions (
	id                VARCHAR(64) NOT NULL PRIMARY KEY,
	username          VARCHAR(255) NOT NULL,
	device_client_id  VARCHAR(255) NOT NULL,
	url               VARCHAR(1024) NOT NULL,
	keys_p256dh       VARCHAR(255) NOT NULL DEFAULT '',
	keys_auth         VARCHAR(255) NOT NULL DEFAULT '',
	verification_code VARCHAR(128) NOT NULL DEFAULT '',
	verified          TINYINT(1) NOT NULL DEFAULT 0,
	expires_at        BIGINT NOT NULL DEFAULT 0,
	types_json        TEXT NOT NULL,
	created_at        BIGINT NOT NULL DEFAULT 0,
	KEY idx_jmap_push_user (username)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

UPDATE users SET privilege_bits = privilege_bits | ((1 << 12) | (1 << 13))
 WHERE (privilege_bits & (1 << 8)) != 0;
