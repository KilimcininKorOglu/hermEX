-- Add IMAP MESSAGELIMIT (RFC 9738) cap to size_limits.
-- 0 disables advertising and enforcing MESSAGELIMIT so existing clients are unaffected.
ALTER TABLE size_limits
    ADD COLUMN IF NOT EXISTS imap_message_limit BIGINT NOT NULL DEFAULT 0;
