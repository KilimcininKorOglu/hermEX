-- migrate:contract
-- DKIM Key Rotation: transition dkim_keys from single-key-per-domain to
-- composite primary key (domain, selector) and add active column.
-- This allows domains to hold multiple selectors concurrently during DNS propagation (grace period).
ALTER TABLE dkim_keys ADD COLUMN IF NOT EXISTS active TINYINT(1) NOT NULL DEFAULT 0;
UPDATE dkim_keys SET active = 1;
ALTER TABLE dkim_keys DROP PRIMARY KEY, ADD PRIMARY KEY (domain, selector);
