-- Commercial DNSBL / URLBL / reputation API keys (encrypted at rest via key_secret).
ALTER TABLE dnsbl_providers
    ADD COLUMN IF NOT EXISTS query_key TEXT;

ALTER TABLE antispam_settings
    ADD COLUMN IF NOT EXISTS spamhaus_dqs_key TEXT,
    ADD COLUMN IF NOT EXISTS abuseipdb_api_key TEXT,
    ADD COLUMN IF NOT EXISTS abuseipdb_hit INT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS abuseipdb_min_score INT NOT NULL DEFAULT 75,
    ADD COLUMN IF NOT EXISTS virustotal_api_key TEXT,
    ADD COLUMN IF NOT EXISTS virustotal_hit INT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS virustotal_min_malicious INT NOT NULL DEFAULT 2;
