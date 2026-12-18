-- ACME DNS-01 challenge settings, reusable DNS provider profiles,
-- and per-domain ACME DNS / wildcard overrides.

ALTER TABLE tls_settings
    ADD COLUMN IF NOT EXISTS acme_challenge VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'tls-alpn-01',
    ADD COLUMN IF NOT EXISTS acme_wildcard TINYINT(1) NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS acme_reconcile_requested_at BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS acme_last_reconcile_at BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS acme_last_error VARCHAR(512) NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS acme_dns_providers (
    id                           BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    name                         VARCHAR(128) NOT NULL,
    provider                     VARCHAR(32) CHARACTER SET ascii NOT NULL,
    is_default                   TINYINT(1) NOT NULL DEFAULT 0,
    enabled                      TINYINT(1) NOT NULL DEFAULT 1,
    domain_patterns_json         TEXT NOT NULL,
    config_json                  TEXT NOT NULL,
    credentials_enc              TEXT NOT NULL,
    override_domain              VARCHAR(255) NOT NULL DEFAULT '',
    resolvers_json               TEXT NOT NULL,
    ttl_seconds                  INT NOT NULL DEFAULT 120,
    propagation_delay_seconds    INT NOT NULL DEFAULT 0,
    propagation_timeout_seconds  INT NOT NULL DEFAULT 120,
    last_test_at                 BIGINT NOT NULL DEFAULT 0,
    last_test_ok                 TINYINT(1) NOT NULL DEFAULT 0,
    last_test_error              VARCHAR(512) NOT NULL DEFAULT '',
    created_at                   BIGINT NOT NULL DEFAULT 0,
    updated_at                   BIGINT NOT NULL DEFAULT 0,
    UNIQUE KEY uq_acme_dns_providers_name (name),
    KEY idx_acme_dns_providers_active (enabled, is_default, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

ALTER TABLE domains
    ADD COLUMN IF NOT EXISTS acme_dns_provider_id BIGINT NULL DEFAULT NULL,
    ADD COLUMN IF NOT EXISTS acme_wildcard TINYINT(1) NULL DEFAULT NULL;
