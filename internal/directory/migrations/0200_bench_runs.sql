-- Persisted capacity benchmark runs produced by hermex-bench, hermex-admin bench,
-- Admin REST/UI, and MCP run_bench. Credentials are never stored here.
CREATE TABLE IF NOT EXISTS bench_runs (
	id             BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	run_id         VARCHAR(64) CHARACTER SET ascii NOT NULL,
	profile        VARCHAR(32) CHARACTER SET ascii NOT NULL,
	target_summary VARCHAR(255) NOT NULL DEFAULT '',
	protocols_json TEXT NOT NULL,
	workers        INT UNSIGNED NOT NULL DEFAULT 1,
	duration_ms    BIGINT UNSIGNED NOT NULL DEFAULT 0,
	allow_write    TINYINT(1) NOT NULL DEFAULT 0,
	status         VARCHAR(24) CHARACTER SET ascii NOT NULL,
	verdict        VARCHAR(24) CHARACTER SET ascii NOT NULL DEFAULT '',
	node_id        INT NOT NULL DEFAULT 0,
	created_by     VARCHAR(255) NOT NULL DEFAULT '',
	started_at     BIGINT NOT NULL,
	finished_at    BIGINT NOT NULL,
	report_json    LONGTEXT NOT NULL,
	PRIMARY KEY (id),
	UNIQUE KEY uq_bench_runs_run_id (run_id),
	KEY idx_bench_runs_started (started_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
