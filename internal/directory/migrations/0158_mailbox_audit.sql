-- mailbox_audit_settings controls which mailbox-access audit events are written
-- into the tamper-evident audit_events stream (category = 'mailbox').
CREATE TABLE IF NOT EXISTS mailbox_audit_settings (
	id              TINYINT NOT NULL PRIMARY KEY,
	enabled         TINYINT(1) NOT NULL DEFAULT 1,
	delegate_read   TINYINT(1) NOT NULL DEFAULT 1,
	delegate_move   TINYINT(1) NOT NULL DEFAULT 1,
	delegate_delete TINYINT(1) NOT NULL DEFAULT 1,
	delegate_export TINYINT(1) NOT NULL DEFAULT 1,
	delegate_send   TINYINT(1) NOT NULL DEFAULT 1,
	admin_access    TINYINT(1) NOT NULL DEFAULT 1,
	owner_access    TINYINT(1) NOT NULL DEFAULT 0,
	owner_read      TINYINT(1) NOT NULL DEFAULT 0,
	owner_move      TINYINT(1) NOT NULL DEFAULT 0,
	owner_delete    TINYINT(1) NOT NULL DEFAULT 0,
	owner_export    TINYINT(1) NOT NULL DEFAULT 0,
	updated_at      BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT IGNORE INTO mailbox_audit_settings (
	id, enabled, delegate_read, delegate_move, delegate_delete,
	delegate_export, delegate_send, admin_access,
	owner_access, owner_read, owner_move, owner_delete, owner_export, updated_at
) VALUES (
	1, 1, 1, 1, 1,
	1, 1, 1,
	0, 0, 0, 0, 0, 0
);
