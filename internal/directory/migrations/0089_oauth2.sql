-- Hybrid OAuth2 / OIDC Identity Providers, per-domain bindings,
-- built-in OAuth2 Authorization Server clients, signing keys, codes, and grants.

CREATE TABLE IF NOT EXISTS oauth_providers (
    id                      BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    name                    VARCHAR(128) NOT NULL,
    provider_type           VARCHAR(32) NOT NULL DEFAULT 'oidc',
    issuer                  VARCHAR(512) NOT NULL,
    authorization_endpoint  VARCHAR(512) NOT NULL DEFAULT '',
    token_endpoint          VARCHAR(512) NOT NULL DEFAULT '',
    jwks_uri                VARCHAR(512) NOT NULL DEFAULT '',
    introspection_endpoint  VARCHAR(512) NOT NULL DEFAULT '',
    client_id               VARCHAR(256) NOT NULL DEFAULT '',
    client_secret           TEXT NOT NULL,
    audience                VARCHAR(256) NOT NULL DEFAULT '',
    scopes                  VARCHAR(512) NOT NULL DEFAULT 'openid email profile',
    username_claim          VARCHAR(64) NOT NULL DEFAULT 'email',
    enabled                 TINYINT(1) NOT NULL DEFAULT 1,
    created_at              BIGINT NOT NULL DEFAULT 0,
    updated_at              BIGINT NOT NULL DEFAULT 0,
    UNIQUE KEY uq_oauth_providers_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS oauth_domain_bindings (
    id            BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    domain_id     INT UNSIGNED NOT NULL,
    provider_id   BIGINT NOT NULL,
    use_builtin   TINYINT(1) NOT NULL DEFAULT 1,
    require_oauth TINYINT(1) NOT NULL DEFAULT 0,
    enabled       TINYINT(1) NOT NULL DEFAULT 1,
    created_at    BIGINT NOT NULL DEFAULT 0,
    updated_at    BIGINT NOT NULL DEFAULT 0,
    UNIQUE KEY uq_oauth_domain_bindings_domain (domain_id),
    KEY idx_oauth_domain_bindings_provider (provider_id),
    CONSTRAINT fk_oauth_bindings_domain
        FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE,
    CONSTRAINT fk_oauth_bindings_provider
        FOREIGN KEY (provider_id) REFERENCES oauth_providers(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS oauth_clients (
    id                      BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    client_id               VARCHAR(128) NOT NULL,
    name                    VARCHAR(128) NOT NULL,
    client_secret           TEXT NOT NULL,
    redirect_uris           TEXT NOT NULL,
    scopes                  VARCHAR(512) NOT NULL DEFAULT 'openid email profile offline_access mail',
    is_public               TINYINT(1) NOT NULL DEFAULT 1,
    enabled                 TINYINT(1) NOT NULL DEFAULT 1,
    created_at              BIGINT NOT NULL DEFAULT 0,
    updated_at              BIGINT NOT NULL DEFAULT 0,
    UNIQUE KEY uq_oauth_clients_client_id (client_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS oauth_signing_keys (
    kid         VARCHAR(64) NOT NULL PRIMARY KEY,
    alg         VARCHAR(16) NOT NULL DEFAULT 'RS256',
    private_pem MEDIUMTEXT NOT NULL,
    public_pem  TEXT NOT NULL,
    active      TINYINT(1) NOT NULL DEFAULT 1,
    created_at  BIGINT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS oauth_auth_codes (
    code_hash              VARCHAR(128) NOT NULL PRIMARY KEY,
    client_id              VARCHAR(128) NOT NULL,
    user_id                INT UNSIGNED NOT NULL,
    redirect_uri           VARCHAR(512) NOT NULL,
    scopes                 VARCHAR(512) NOT NULL,
    code_challenge         VARCHAR(128) NOT NULL,
    code_challenge_method  VARCHAR(16) NOT NULL DEFAULT 'S256',
    nonce                  VARCHAR(256) NOT NULL DEFAULT '',
    expires_at             BIGINT NOT NULL,
    used                   TINYINT(1) NOT NULL DEFAULT 0,
    KEY idx_oauth_codes_expires (expires_at),
    CONSTRAINT fk_oauth_codes_user
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS oauth_grants (
    id                 BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    user_id            INT UNSIGNED NOT NULL,
    client_id          VARCHAR(128) NOT NULL,
    client_name        VARCHAR(128) NOT NULL DEFAULT '',
    scopes             VARCHAR(512) NOT NULL,
    refresh_token_hash VARCHAR(128) NOT NULL DEFAULT '',
    token_jti          VARCHAR(128) NOT NULL DEFAULT '',
    expires_at         BIGINT NOT NULL,
    last_used_at       BIGINT NOT NULL DEFAULT 0,
    created_at         BIGINT NOT NULL DEFAULT 0,
    revoked            TINYINT(1) NOT NULL DEFAULT 0,
    KEY idx_oauth_grants_user (user_id),
    KEY idx_oauth_grants_refresh (refresh_token_hash),
    KEY idx_oauth_grants_jti (token_jti),
    CONSTRAINT fk_oauth_grants_user
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
