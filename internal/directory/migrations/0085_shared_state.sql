-- Shared cluster state replacing per-node local files: AV quarantine payloads,
-- transport/DLP moderation payloads, antispam Bayes/rules artifacts, OAB generated
-- files, cross-node notify wake bus, and CertMagic ACME storage. Expand-only.
CREATE TABLE IF NOT EXISTS av_quarantine_payloads (
	quarantine_id BIGINT UNSIGNED NOT NULL,
	body          LONGBLOB NOT NULL,
	created_at    BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (quarantine_id),
	CONSTRAINT fk_avq_payload FOREIGN KEY (quarantine_id) REFERENCES av_quarantine(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS moderation_payloads (
	moderation_id BIGINT UNSIGNED NOT NULL,
	body          LONGBLOB NOT NULL,
	created_at    BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (moderation_id),
	CONSTRAINT fk_mod_payload FOREIGN KEY (moderation_id) REFERENCES moderation_queue(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS antispam_artifacts (
	kind       VARCHAR(32) CHARACTER SET ascii NOT NULL,
	body       LONGBLOB NOT NULL,
	sha256     CHAR(64) CHARACTER SET ascii NOT NULL DEFAULT '',
	version    BIGINT UNSIGNED NOT NULL DEFAULT 1,
	updated_at BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (kind)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS oab_files (
	oab_guid   CHAR(36) CHARACTER SET ascii NOT NULL,
	is_snap    TINYINT(1) NOT NULL DEFAULT 0,
	filename   VARCHAR(128) CHARACTER SET ascii NOT NULL,
	body       LONGBLOB NOT NULL,
	sha256     CHAR(64) CHARACTER SET ascii NOT NULL DEFAULT '',
	size_bytes BIGINT UNSIGNED NOT NULL DEFAULT 0,
	updated_at BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (oab_guid, is_snap, filename)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS notify_events (
	id         BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	mailbox    VARCHAR(512) NOT NULL,
	op         VARCHAR(32) CHARACTER SET ascii NOT NULL,
	cn         BIGINT UNSIGNED NOT NULL DEFAULT 0,
	mid        VARCHAR(255) NOT NULL DEFAULT '',
	origin     VARCHAR(64) CHARACTER SET ascii NOT NULL DEFAULT '',
	created_at BIGINT NOT NULL,
	PRIMARY KEY (id),
	INDEX idx_notify_events_created (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS acme_storage (
	k          VARCHAR(512) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
	v          LONGBLOB NOT NULL,
	size_bytes BIGINT NOT NULL DEFAULT 0,
	updated_at BIGINT NOT NULL,
	PRIMARY KEY (k),
	INDEX idx_acme_storage_updated (updated_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
