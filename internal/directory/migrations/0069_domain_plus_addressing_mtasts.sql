-- Per-domain Plus Addressing (RFC 5233) and MTA-STS (RFC 8461) toggles.
-- plus_addressing enables detail tag parsing (user+tag@domain) resolving to
-- the base account; defaults on (1). mta_sts_enabled gates publishing of the
-- MTA-STS policy for this domain over HTTPS and lists its DNS records; defaults off (0).

ALTER TABLE domains ADD COLUMN IF NOT EXISTS plus_addressing TINYINT(1) NOT NULL DEFAULT 1;
ALTER TABLE domains ADD COLUMN IF NOT EXISTS mta_sts_enabled TINYINT(1) NOT NULL DEFAULT 0;
