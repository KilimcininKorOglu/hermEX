-- RFC 8689 REQUIRETLS flag per message and RFC 3461/3464 DELAY DSN state
-- per recipient so a delayed recipient emits at most one delayed report.

ALTER TABLE messages   ADD COLUMN require_tls    INTEGER NOT NULL DEFAULT 0;
ALTER TABLE recipients ADD COLUMN delay_notified INTEGER NOT NULL DEFAULT 0;
