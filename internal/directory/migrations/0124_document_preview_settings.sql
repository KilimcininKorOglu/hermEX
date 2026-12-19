-- Global operator policy row controlling safe server-side document preview,
-- allowed format groups, code line cap, and optional external ONLYOFFICE Docs integration.

CREATE TABLE IF NOT EXISTS document_preview_settings (
	id                         TINYINT UNSIGNED NOT NULL,
	enabled                    TINYINT(1) NOT NULL DEFAULT 1,
	max_file_bytes             INT UNSIGNED NOT NULL DEFAULT 10485760,
	allow_pdf                  TINYINT(1) NOT NULL DEFAULT 1,
	allow_office               TINYINT(1) NOT NULL DEFAULT 1,
	allow_eml                  TINYINT(1) NOT NULL DEFAULT 1,
	allow_calendar_contact     TINYINT(1) NOT NULL DEFAULT 1,
	allow_code                 TINYINT(1) NOT NULL DEFAULT 1,
	allow_images               TINYINT(1) NOT NULL DEFAULT 1,
	max_code_lines             INT UNSIGNED NOT NULL DEFAULT 2000,
	onlyoffice_enabled         TINYINT(1) NOT NULL DEFAULT 0,
	onlyoffice_url             VARCHAR(512) NOT NULL DEFAULT '',
	onlyoffice_jwt_secret      TEXT NOT NULL,
	onlyoffice_public_base_url VARCHAR(512) NOT NULL DEFAULT '',
	onlyoffice_allow_internal  TINYINT(1) NOT NULL DEFAULT 0,
	updated_at                 BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
