-- 0080_domain_canned_responses.sql
-- Domain-scoped shared canned responses / email templates managed by admins
-- and available to every user of that domain in webmail.

CREATE TABLE IF NOT EXISTS domain_canned_responses (
	id         BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	domain_id  INT UNSIGNED NOT NULL,
	name       VARCHAR(120) NOT NULL,
	category   VARCHAR(60) NOT NULL DEFAULT '',
	shortcut   VARCHAR(32) NOT NULL DEFAULT '',
	subject    VARCHAR(255) NOT NULL DEFAULT '',
	body       MEDIUMTEXT NOT NULL,
	is_html    TINYINT(1) NOT NULL DEFAULT 0,
	created_at BIGINT NOT NULL,
	updated_at BIGINT NOT NULL,
	PRIMARY KEY (id),
	UNIQUE KEY uq_domain_canned_name (domain_id, name),
	KEY idx_domain_canned_domain (domain_id),
	CONSTRAINT fk_domain_canned_domain FOREIGN KEY (domain_id) REFERENCES domains (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
