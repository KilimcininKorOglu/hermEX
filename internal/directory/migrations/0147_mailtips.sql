-- 0147_mailtips.sql
-- Adds CustomMailTip storage on users (shared across mailbox, room, equipment,
-- shared mailbox, and distribution-list rows) and moderation controls on mlists.

ALTER TABLE users
	ADD COLUMN custom_mail_tip VARCHAR(2000) NOT NULL DEFAULT '';

ALTER TABLE mlists
	ADD COLUMN moderation_enabled TINYINT(1) NOT NULL DEFAULT 0,
	ADD COLUMN moderators_json TEXT NULL;
