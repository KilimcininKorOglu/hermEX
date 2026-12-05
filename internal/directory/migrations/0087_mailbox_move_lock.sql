-- 0087_mailbox_move_lock.sql
-- Short-lived cutover lock table preventing concurrent mailbox writes during
-- final sync and homeserver cutover of a live pod-to-pod mailbox move.

CREATE TABLE IF NOT EXISTS mailbox_move_locks (
	username    VARCHAR(320) CHARACTER SET ascii NOT NULL PRIMARY KEY,
	job_id      INT UNSIGNED NOT NULL,
	source_node TINYINT UNSIGNED NOT NULL,
	target_node TINYINT UNSIGNED NOT NULL,
	locked_until BIGINT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
