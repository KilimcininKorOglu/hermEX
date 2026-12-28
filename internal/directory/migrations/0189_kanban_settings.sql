-- Global policy row controlling the Webmail follow-up Mini Kanban board and label/flag sync.

CREATE TABLE IF NOT EXISTS kanban_settings (
	id                 TINYINT UNSIGNED NOT NULL,
	enabled            TINYINT(1) NOT NULL DEFAULT 1,
	sync_followup_flag TINYINT(1) NOT NULL DEFAULT 1,
	include_flagged    TINYINT(1) NOT NULL DEFAULT 1,
	todo_label         VARCHAR(64) NOT NULL DEFAULT 'Board: Todo',
	waiting_label      VARCHAR(64) NOT NULL DEFAULT 'Board: Waiting',
	done_label         VARCHAR(64) NOT NULL DEFAULT 'Board: Done',
	max_items          INT UNSIGNED NOT NULL DEFAULT 200,
	updated_at         BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
