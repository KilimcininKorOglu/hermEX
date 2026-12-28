-- Global policy row and per-user leave approval records for the Team OOO Overlay Board.

CREATE TABLE IF NOT EXISTS team_ooo_settings (
	id                        TINYINT UNSIGNED NOT NULL,
	enabled                   TINYINT(1) NOT NULL DEFAULT 1,
	require_manager_approval  TINYINT(1) NOT NULL DEFAULT 1,
	auto_create_calendar_event TINYINT(1) NOT NULL DEFAULT 1,
	auto_enable_oof           TINYINT(1) NOT NULL DEFAULT 0,
	show_working_elsewhere    TINYINT(1) NOT NULL DEFAULT 1,
	max_window_days           INT UNSIGNED NOT NULL DEFAULT 92,
	max_members               INT UNSIGNED NOT NULL DEFAULT 50,
	max_leave_days            INT UNSIGNED NOT NULL DEFAULT 60,
	updated_at                BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS leave_requests (
	id                BIGINT NOT NULL AUTO_INCREMENT,
	domain_id         BIGINT NOT NULL,
	user_email        VARCHAR(255) NOT NULL,
	approver_email    VARCHAR(255) NOT NULL DEFAULT '',
	leave_type        VARCHAR(32) NOT NULL DEFAULT 'vacation',
	start_date        CHAR(10) NOT NULL,
	end_date          CHAR(10) NOT NULL,
	reason            VARCHAR(500) NOT NULL DEFAULT '',
	status            VARCHAR(16) NOT NULL DEFAULT 'pending',
	decision_note     VARCHAR(500) NOT NULL DEFAULT '',
	decided_by        VARCHAR(255) NOT NULL DEFAULT '',
	calendar_event_id BIGINT NOT NULL DEFAULT 0,
	created_at        BIGINT NOT NULL DEFAULT 0,
	decided_at        BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id),
	KEY idx_leave_domain_status_dates (domain_id, status, start_date, end_date),
	KEY idx_leave_user_dates (user_email, start_date),
	KEY idx_leave_approver_status (approver_email, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
