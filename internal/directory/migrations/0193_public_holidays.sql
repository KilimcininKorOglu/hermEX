CREATE TABLE IF NOT EXISTS holiday_packs (
	code          VARCHAR(16) NOT NULL PRIMARY KEY,
	name          VARCHAR(255) NOT NULL,
	native_name   VARCHAR(255) NOT NULL DEFAULT '',
	timezone      VARCHAR(64) NOT NULL DEFAULT 'UTC',
	default_color VARCHAR(16) NOT NULL DEFAULT '#10b981',
	source        VARCHAR(16) NOT NULL DEFAULT 'builtin',
	enabled       TINYINT(1) NOT NULL DEFAULT 1,
	version       INT UNSIGNED NOT NULL DEFAULT 1,
	event_count   INT NOT NULL DEFAULT 0,
	updated_at    BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS holiday_pack_events (
	id           BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
	pack_code    VARCHAR(16) NOT NULL,
	uid          VARCHAR(191) NOT NULL,
	summary      VARCHAR(255) NOT NULL,
	description  VARCHAR(1024) NOT NULL DEFAULT '',
	start_date   CHAR(10) NOT NULL,
	end_date     CHAR(10) NOT NULL,
	holiday_type VARCHAR(32) NOT NULL DEFAULT 'national',
	UNIQUE KEY uk_holiday_ev (pack_code, uid),
	INDEX idx_holiday_ev_date (pack_code, start_date, end_date),
	CONSTRAINT fk_holiday_ev_pack FOREIGN KEY (pack_code)
		REFERENCES holiday_packs (code) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS domain_holiday_packs (
	domain_id  INT UNSIGNED NOT NULL,
	pack_code  VARCHAR(16) NOT NULL,
	color      VARCHAR(16) NOT NULL DEFAULT '',
	updated_at BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (domain_id, pack_code),
	CONSTRAINT fk_dom_holiday_dom FOREIGN KEY (domain_id)
		REFERENCES domains (id) ON DELETE CASCADE ON UPDATE CASCADE,
	CONSTRAINT fk_dom_holiday_pack FOREIGN KEY (pack_code)
		REFERENCES holiday_packs (code) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS user_holiday_subscriptions (
	user_id    INT UNSIGNED NOT NULL,
	pack_code  VARCHAR(16) NOT NULL,
	enabled    TINYINT(1) NOT NULL DEFAULT 1,
	color      VARCHAR(16) NOT NULL DEFAULT '',
	updated_at BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (user_id, pack_code),
	CONSTRAINT fk_user_holiday_user FOREIGN KEY (user_id)
		REFERENCES users (id) ON DELETE CASCADE ON UPDATE CASCADE,
	CONSTRAINT fk_user_holiday_pack FOREIGN KEY (pack_code)
		REFERENCES holiday_packs (code) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
