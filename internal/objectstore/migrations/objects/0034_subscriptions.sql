-- 0034_subscriptions.sql
-- Per-mailbox newsletter unsubscribe state ledger (RFC 8058 / RFC 2369).
-- Each statement is separated by semicolon for the SQLite migration runner.

CREATE TABLE IF NOT EXISTS subscription_actions (
	sub_key         TEXT PRIMARY KEY,
	sender_email    TEXT NOT NULL DEFAULT '',
	list_id         TEXT NOT NULL DEFAULT '',
	status          TEXT NOT NULL DEFAULT 'active',
	method          TEXT NOT NULL DEFAULT '',
	target          TEXT NOT NULL DEFAULT '',
	unsubscribed_at INTEGER NOT NULL DEFAULT 0,
	last_error      TEXT NOT NULL DEFAULT '',
	updated_at      INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_subscription_actions_status ON subscription_actions(status);
