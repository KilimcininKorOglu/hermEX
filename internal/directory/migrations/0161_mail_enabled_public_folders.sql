-- 0161_mail_enabled_public_folders.sql
-- Adds mail-enabled SMTP routing, aliases, Send As grants, and delivery options for public folders.

CREATE TABLE IF NOT EXISTS public_folder_mail_configs (
	id BIGINT AUTO_INCREMENT PRIMARY KEY,
	domain_id INT UNSIGNED NOT NULL,
	folder_id BIGINT NOT NULL,
	primary_email VARCHAR(255) NOT NULL,
	display_name VARCHAR(255) NOT NULL DEFAULT '',
	enabled TINYINT(1) NOT NULL DEFAULT 1,
	require_auth TINYINT(1) NOT NULL DEFAULT 1,
	hidden_from_gal TINYINT(1) NOT NULL DEFAULT 0,
	copy_sent_to_folder TINYINT(1) NOT NULL DEFAULT 0,
	send_as_users_json LONGTEXT NOT NULL,
	created_at BIGINT NOT NULL DEFAULT 0,
	updated_at BIGINT NOT NULL DEFAULT 0,
	UNIQUE KEY uq_pf_mail_domain_folder (domain_id, folder_id),
	UNIQUE KEY uq_pf_mail_primary_email (primary_email),
	KEY idx_pf_mail_domain_enabled (domain_id, enabled),
	CONSTRAINT fk_pf_mail_domain FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS public_folder_mail_aliases (
	id BIGINT AUTO_INCREMENT PRIMARY KEY,
	config_id BIGINT NOT NULL,
	address VARCHAR(255) NOT NULL,
	UNIQUE KEY uq_pf_mail_alias_addr (address),
	KEY idx_pf_mail_alias_cfg (config_id),
	CONSTRAINT fk_pf_mail_alias_cfg FOREIGN KEY (config_id) REFERENCES public_folder_mail_configs(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
