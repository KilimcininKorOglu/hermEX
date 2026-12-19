-- Disposable / Masked Email aliases and global operator policy settings.
-- Masked emails allow users to generate per-site random aliases, mute them
-- temporarily (disabled -> SMTP 550 5.1.1), or delete them permanently
-- (deleted tombstone -> SMTP 550 5.1.1, address stays reserved forever).

CREATE TABLE IF NOT EXISTS masked_email_settings (
	id                   TINYINT UNSIGNED NOT NULL,
	enabled              TINYINT(1) NOT NULL DEFAULT 1,
	max_per_user         INT UNSIGNED NOT NULL DEFAULT 200,
	default_format       VARCHAR(16) NOT NULL DEFAULT 'words',
	allow_custom_prefix  TINYINT(1) NOT NULL DEFAULT 1,
	allow_domain_aliases TINYINT(1) NOT NULL DEFAULT 1,
	updated_at           BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS masked_emails (
	id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	public_id       VARCHAR(64) NOT NULL,
	user_id         INT UNSIGNED NOT NULL,
	username        VARCHAR(255) NOT NULL,
	domain_id       INT UNSIGNED NOT NULL,
	email           VARCHAR(255) NOT NULL,
	state           VARCHAR(16) NOT NULL DEFAULT 'pending',
	for_domain      VARCHAR(255) NOT NULL DEFAULT '',
	description     VARCHAR(255) NOT NULL DEFAULT '',
	url             VARCHAR(512) NOT NULL DEFAULT '',
	created_by      VARCHAR(64) NOT NULL DEFAULT 'webmail',
	message_count   BIGINT UNSIGNED NOT NULL DEFAULT 0,
	last_message_at BIGINT NOT NULL DEFAULT 0,
	created_at      BIGINT NOT NULL DEFAULT 0,
	updated_at      BIGINT NOT NULL DEFAULT 0,
	deleted_at      BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id),
	UNIQUE KEY uq_masked_emails_public_id (public_id),
	UNIQUE KEY uq_masked_emails_email (email),
	KEY idx_masked_emails_user_state (user_id, state),
	KEY idx_masked_emails_domain_state (domain_id, state),
	CONSTRAINT fk_masked_emails_user FOREIGN KEY (user_id)
		REFERENCES users(id) ON DELETE CASCADE,
	CONSTRAINT fk_masked_emails_domain FOREIGN KEY (domain_id)
		REFERENCES domains(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
