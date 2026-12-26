-- Post-delivery Safety Net recovery store for MariaDB relay spools.
-- Retains local and outbound-relayed messages with SHA-256 digests so
-- operators can replay delivered mail after sudden pod or disk loss.

CREATE TABLE IF NOT EXISTS relay_safety_net (
	id               BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
	kind             VARCHAR(16)  NOT NULL,
	node_id          INT          NOT NULL DEFAULT 0,
	envelope_from    VARCHAR(320) NOT NULL DEFAULT '',
	recipient        VARCHAR(320) NOT NULL,
	recipient_domain VARCHAR(255) NOT NULL DEFAULT '',
	message_id_hdr   VARCHAR(512) NOT NULL DEFAULT '',
	subject          VARCHAR(512) NOT NULL DEFAULT '',
	body             LONGBLOB     NOT NULL,
	size_bytes       INT UNSIGNED NOT NULL,
	sha256           CHAR(64)     NOT NULL,
	target_host      VARCHAR(255) NOT NULL DEFAULT '',
	source_queue_id  BIGINT       NOT NULL DEFAULT 0,
	delivered_at     BIGINT       NOT NULL,
	expires_at       BIGINT       NOT NULL,
	replay_count     INT UNSIGNED NOT NULL DEFAULT 0,
	last_replayed_at BIGINT       NOT NULL DEFAULT 0,
	KEY idx_relay_sn_expires (expires_at),
	KEY idx_relay_sn_filter (delivered_at, kind, recipient_domain, id),
	KEY idx_relay_sn_rcpt (recipient, delivered_at),
	KEY idx_relay_sn_msgid (message_id_hdr(191))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
