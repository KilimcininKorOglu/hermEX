-- Add disclaimers_json to moderation_queue so approved moderated messages
-- carry any matched transport rule disclaimers into final delivery.
ALTER TABLE moderation_queue
	ADD COLUMN IF NOT EXISTS disclaimers_json MEDIUMTEXT NOT NULL DEFAULT '' AFTER headers_json;
