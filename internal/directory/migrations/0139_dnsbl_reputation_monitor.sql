-- 0139_dnsbl_reputation_monitor.sql
-- Adds DNSBL/RBL reputation monitoring settings, provider catalog, per-IP
-- reputation status snapshots, and scan run history.

CREATE TABLE IF NOT EXISTS dnsbl_monitor_settings (
	id                     TINYINT NOT NULL PRIMARY KEY DEFAULT 1,
	enabled                TINYINT(1) NOT NULL DEFAULT 1,
	interval_minutes       INT NOT NULL DEFAULT 30,
	dns_timeout_sec        INT NOT NULL DEFAULT 5,
	verify_rfc5782         TINYINT(1) NOT NULL DEFAULT 1,
	include_server_ips     TINYINT(1) NOT NULL DEFAULT 1,
	extra_ips_json         TEXT NOT NULL,
	auto_pause_enabled     TINYINT(1) NOT NULL DEFAULT 1,
	auto_pause_min_hits    INT NOT NULL DEFAULT 1,
	prevent_pause_last_ip  TINYINT(1) NOT NULL DEFAULT 1,
	auto_resume_on_delist  TINYINT(1) NOT NULL DEFAULT 0,
	notify_on_delist       TINYINT(1) NOT NULL DEFAULT 1,
	alert_target_ids_json  TEXT NOT NULL,
	history_retention_days INT NOT NULL DEFAULT 30,
	last_sweep_at          BIGINT NOT NULL DEFAULT 0,
	updated_at             BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT IGNORE INTO dnsbl_monitor_settings (
	id, enabled, interval_minutes, dns_timeout_sec, verify_rfc5782,
	include_server_ips, extra_ips_json, auto_pause_enabled, auto_pause_min_hits,
	prevent_pause_last_ip, auto_resume_on_delist, notify_on_delist,
	alert_target_ids_json, history_retention_days, last_sweep_at, updated_at
) VALUES (
	1, 1, 30, 5, 1,
	1, '[]', 1, 1,
	1, 0, 1,
	'[]', 30, 0, 0
);

CREATE TABLE IF NOT EXISTS dnsbl_providers (
	id                  BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
	zone                VARCHAR(255) NOT NULL,
	name                VARCHAR(128) NOT NULL,
	info_url            VARCHAR(512) NOT NULL DEFAULT '',
	enabled             TINYINT(1) NOT NULL DEFAULT 1,
	weight              INT NOT NULL DEFAULT 100,
	ipv6_supported      TINYINT(1) NOT NULL DEFAULT 1,
	expected_codes_json TEXT NOT NULL,
	last_health         VARCHAR(32) NOT NULL DEFAULT 'unknown',
	last_health_detail  VARCHAR(512) NOT NULL DEFAULT '',
	last_checked_at     BIGINT NOT NULL DEFAULT 0,
	created_at          BIGINT NOT NULL DEFAULT 0,
	updated_at          BIGINT NOT NULL DEFAULT 0,
	UNIQUE KEY uq_dnsbl_providers_zone (zone)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT IGNORE INTO dnsbl_providers (
	zone, name, info_url, enabled, weight, ipv6_supported, expected_codes_json,
	last_health, last_health_detail, last_checked_at, created_at, updated_at
) VALUES
	('zen.spamhaus.org', 'Spamhaus ZEN', 'https://check.spamhaus.org/', 1, 100, 1, '[]', 'unknown', '', 0, 0, 0),
	('bl.spamcop.net', 'SpamCop', 'https://www.spamcop.net/bl.shtml', 1, 90, 0, '[]', 'unknown', '', 0, 0, 0),
	('b.barracudacentral.org', 'Barracuda Reputation', 'https://www.barracudacentral.org/lookups', 1, 90, 0, '[]', 'unknown', '', 0, 0, 0),
	('bl.mailspike.net', 'Mailspike', 'https://mailspike.org/iplookup.html', 1, 80, 0, '[]', 'unknown', '', 0, 0, 0),
	('psbl.surriel.com', 'PSBL', 'https://psbl.org/listing', 1, 70, 0, '[]', 'unknown', '', 0, 0, 0),
	('dnsbl.dronebl.org', 'DroneBL', 'https://dronebl.org/lookup', 1, 70, 1, '[]', 'unknown', '', 0, 0, 0);

CREATE TABLE IF NOT EXISTS dnsbl_ip_status (
	ip                   VARCHAR(64) NOT NULL PRIMARY KEY,
	sources_json         TEXT NOT NULL,
	egress_ip_ids_json   TEXT NOT NULL,
	status               VARCHAR(32) NOT NULL DEFAULT 'unknown',
	hit_count            INT NOT NULL DEFAULT 0,
	listed_zones_json    TEXT NOT NULL,
	auto_paused          TINYINT(1) NOT NULL DEFAULT 0,
	pause_skipped_reason VARCHAR(255) NOT NULL DEFAULT '',
	first_listed_at      BIGINT NOT NULL DEFAULT 0,
	last_listed_at       BIGINT NOT NULL DEFAULT 0,
	last_clean_at        BIGINT NOT NULL DEFAULT 0,
	last_checked_at      BIGINT NOT NULL DEFAULT 0,
	updated_at           BIGINT NOT NULL DEFAULT 0,
	KEY idx_dnsbl_ip_status_state (status, last_checked_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS dnsbl_check_runs (
	id                  BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
	trigger_type        VARCHAR(32) NOT NULL,
	actor               VARCHAR(191) NOT NULL DEFAULT '',
	target_ip           VARCHAR(64) NOT NULL DEFAULT '',
	ips_checked         INT NOT NULL DEFAULT 0,
	ips_listed          INT NOT NULL DEFAULT 0,
	ips_auto_paused     INT NOT NULL DEFAULT 0,
	ips_auto_resumed    INT NOT NULL DEFAULT 0,
	providers_checked   INT NOT NULL DEFAULT 0,
	providers_unhealthy INT NOT NULL DEFAULT 0,
	status              VARCHAR(32) NOT NULL,
	summary             VARCHAR(512) NOT NULL DEFAULT '',
	results_json        LONGTEXT NOT NULL,
	started_at          BIGINT NOT NULL,
	finished_at         BIGINT NOT NULL,
	KEY idx_dnsbl_check_runs_started (started_at),
	KEY idx_dnsbl_check_runs_status (status, started_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
