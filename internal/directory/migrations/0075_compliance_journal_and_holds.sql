-- Compliance journaling rules (MS-XJRNL) and litigation holds.
-- journal_rules mirror transport_rules scope semantics (global/org/domain) and
-- replicate inbound/outbound/internal traffic to an archival journal_email.
-- litigation_holds protect user, domain, or org mailboxes from deletion and
-- recoverable-items purge. Idempotent.
CREATE TABLE IF NOT EXISTS journal_rules (
	id               BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	name             VARCHAR(128) NOT NULL,
	scope_type       VARCHAR(16) NOT NULL DEFAULT 'global',
	scope_id         BIGINT UNSIGNED NOT NULL DEFAULT 0,
	enabled          TINYINT(1) NOT NULL DEFAULT 1,
	journal_email    VARCHAR(320) CHARACTER SET ascii NOT NULL,
	recipient_filter VARCHAR(320) CHARACTER SET ascii NOT NULL DEFAULT '',
	journal_scope    VARCHAR(16) NOT NULL DEFAULT 'all',
	created_at       BIGINT NOT NULL,
	updated_at       BIGINT NOT NULL,
	PRIMARY KEY (id),
	KEY idx_journal_rules_scope (scope_type, scope_id, id),
	KEY idx_journal_rules_active (enabled, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS litigation_holds (
	id           BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	target_type  VARCHAR(16) NOT NULL,
	target_id    BIGINT UNSIGNED NOT NULL,
	target_label VARCHAR(320) NOT NULL,
	enabled      TINYINT(1) NOT NULL DEFAULT 1,
	reason       VARCHAR(512) NOT NULL DEFAULT '',
	created_by   VARCHAR(320) CHARACTER SET ascii NOT NULL DEFAULT '',
	expires_at   BIGINT NOT NULL DEFAULT 0,
	created_at   BIGINT NOT NULL,
	updated_at   BIGINT NOT NULL,
	PRIMARY KEY (id),
	UNIQUE KEY uq_litigation_holds_target (target_type, target_id),
	KEY idx_litigation_holds_active (enabled, expires_at, target_type, target_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
