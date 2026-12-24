-- Add operator toggle for IMAP LITERAL+ vs LITERAL- (RFC 7888 section 5).
-- Default 0 keeps LITERAL- active (4096-byte cap on non-synchronizing literals).
ALTER TABLE size_limits
    ADD COLUMN IF NOT EXISTS imap_literal_plus TINYINT(1) NOT NULL DEFAULT 0;
