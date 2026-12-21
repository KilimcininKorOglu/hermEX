CREATE TABLE IF NOT EXISTS item_version_settings (
	id                     TINYINT NOT NULL PRIMARY KEY,
	enabled                TINYINT(1) NOT NULL DEFAULT 1,
	include_personal       TINYINT(1) NOT NULL DEFAULT 0,
	require_lock           TINYINT(1) NOT NULL DEFAULT 0,
	max_revisions_per_item INT NOT NULL DEFAULT 50,
	retention_days         INT NOT NULL DEFAULT 90,
	updated_at             BIGINT NOT NULL DEFAULT 0
);

INSERT IGNORE INTO item_version_settings (
	id, enabled, include_personal, require_lock,
	max_revisions_per_item, retention_days, updated_at
) VALUES (
	1, 1, 0, 0,
	50, 90, 0
);
