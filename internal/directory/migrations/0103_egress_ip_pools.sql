-- 0103_egress_ip_pools.sql
-- Adds outbound egress IP pools, per-IP HELO/PTR and warmup configuration,
-- domain/org pool assignments, and per-day/hour egress delivery usage counters.

CREATE TABLE IF NOT EXISTS egress_ip_pools (
	id               BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
	name             VARCHAR(64) NOT NULL,
	description      VARCHAR(255) NOT NULL DEFAULT '',
	is_default       TINYINT(1) NOT NULL DEFAULT 0,
	overflow_pool_id BIGINT NULL,
	strict_local     TINYINT(1) NOT NULL DEFAULT 0,
	enabled          TINYINT(1) NOT NULL DEFAULT 1,
	created_at       BIGINT NOT NULL,
	updated_at       BIGINT NOT NULL,
	UNIQUE KEY uq_egress_ip_pools_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS egress_ips (
	id                         BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
	pool_id                    BIGINT NOT NULL,
	ip                         VARCHAR(64) NOT NULL,
	helo_name                  VARCHAR(255) NOT NULL DEFAULT '',
	ptr_host                   VARCHAR(255) NOT NULL DEFAULT '',
	server_id                  TINYINT UNSIGNED NULL,
	weight                     INT NOT NULL DEFAULT 100,
	enabled                    TINYINT(1) NOT NULL DEFAULT 1,
	paused                     TINYINT(1) NOT NULL DEFAULT 0,
	pause_reason               VARCHAR(255) NOT NULL DEFAULT '',
	warmup_enabled             TINYINT(1) NOT NULL DEFAULT 0,
	warmup_profile             VARCHAR(32) NOT NULL DEFAULT 'standard',
	warmup_schedule_json       TEXT NOT NULL,
	warmup_started_at          BIGINT NOT NULL DEFAULT 0,
	warmup_hourly_pacing       TINYINT(1) NOT NULL DEFAULT 1,
	warmup_auto_pause          TINYINT(1) NOT NULL DEFAULT 0,
	warmup_error_threshold_pct INT NOT NULL DEFAULT 25,
	created_at                 BIGINT NOT NULL,
	updated_at                 BIGINT NOT NULL,
	UNIQUE KEY uq_egress_ips_pool_ip (pool_id, ip),
	KEY idx_egress_ips_pool (pool_id),
	KEY idx_egress_ips_server (server_id),
	CONSTRAINT fk_egress_ips_pool
		FOREIGN KEY (pool_id) REFERENCES egress_ip_pools(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS egress_pool_assignments (
	scope_type VARCHAR(16) NOT NULL,
	scope_id   BIGINT NOT NULL,
	pool_id    BIGINT NOT NULL,
	updated_at BIGINT NOT NULL,
	PRIMARY KEY (scope_type, scope_id),
	KEY idx_egress_assign_pool (pool_id),
	CONSTRAINT fk_egress_assign_pool
		FOREIGN KEY (pool_id) REFERENCES egress_ip_pools(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS egress_ip_usage (
	ip              VARCHAR(64) NOT NULL,
	usage_day       CHAR(10) NOT NULL,
	usage_hour      TINYINT UNSIGNED NOT NULL,
	sent_count      INT NOT NULL DEFAULT 0,
	temp_fail_count INT NOT NULL DEFAULT 0,
	perm_fail_count INT NOT NULL DEFAULT 0,
	updated_at      BIGINT NOT NULL,
	PRIMARY KEY (ip, usage_day, usage_hour),
	KEY idx_egress_usage_day (usage_day)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
