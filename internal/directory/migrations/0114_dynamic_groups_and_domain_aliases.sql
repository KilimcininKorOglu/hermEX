-- Dynamic query-based distribution groups and domain aliases (alias domains).

ALTER TABLE mlists
	ADD COLUMN IF NOT EXISTS dynamic_filter TEXT DEFAULT NULL;

CREATE TABLE IF NOT EXISTS domain_aliases (
	id               INT UNSIGNED NOT NULL AUTO_INCREMENT,
	alias_domain     VARCHAR(255) CHARACTER SET ascii NOT NULL,
	target_domain_id INT UNSIGNED NOT NULL,
	status           TINYINT NOT NULL DEFAULT 0,
	allow_send_as    TINYINT(1) NOT NULL DEFAULT 1,
	mta_sts_enabled  TINYINT(1) NOT NULL DEFAULT 0,
	wkd_enabled      TINYINT(1) NOT NULL DEFAULT 0,
	dane_enabled     TINYINT(1) NOT NULL DEFAULT 0,
	created_at       BIGINT NOT NULL DEFAULT 0,
	updated_at       BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id),
	UNIQUE KEY uq_domain_aliases_name (alias_domain),
	KEY idx_domain_aliases_target (target_domain_id),
	CONSTRAINT fk_domain_aliases_target FOREIGN KEY (target_domain_id)
		REFERENCES domains (id) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
