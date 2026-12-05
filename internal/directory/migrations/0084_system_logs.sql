-- system_logs stores centralized operational log events across all daemons.
-- Fixed query columns are indexed while protocol-specific Fields live in
-- fields_json for schema-flexible structured logging without extra migrations.
CREATE TABLE IF NOT EXISTS system_logs (
	id             BIGINT NOT NULL AUTO_INCREMENT,
	occurred_at_ns BIGINT NOT NULL,
	level          VARCHAR(16) CHARACTER SET ascii NOT NULL,
	subsystem      VARCHAR(32) CHARACTER SET ascii NOT NULL,
	event          VARCHAR(128) CHARACTER SET ascii NOT NULL,
	user           VARCHAR(255) NOT NULL DEFAULT '',
	remote_addr    VARCHAR(64) CHARACTER SET ascii NOT NULL DEFAULT '',
	request_id     VARCHAR(64) CHARACTER SET ascii NOT NULL DEFAULT '',
	duration_ms    BIGINT NOT NULL DEFAULT 0,
	fields_json    LONGTEXT NOT NULL CHECK (JSON_VALID(fields_json)),
	err            TEXT NOT NULL,
	PRIMARY KEY (id),
	INDEX idx_syslogs_time (occurred_at_ns, id),
	INDEX idx_syslogs_sub_time (subsystem, occurred_at_ns),
	INDEX idx_syslogs_evt_time (event, occurred_at_ns),
	INDEX idx_syslogs_user_time (user, occurred_at_ns),
	INDEX idx_syslogs_lvl_time (level, occurred_at_ns)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
