-- Enterprise Web SSO (OIDC, OAuth2, SAML 2.0) providers, domain bindings,
-- transient auth states, SAML assertion replay protection, and federated sessions.

CREATE TABLE IF NOT EXISTS sso_providers (
    id                          BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    slug                        VARCHAR(64) NOT NULL,
    name                        VARCHAR(128) NOT NULL,
    provider_type               VARCHAR(16) NOT NULL DEFAULT 'oidc',
    enabled                     TINYINT(1) NOT NULL DEFAULT 1,
    webmail_enabled             TINYINT(1) NOT NULL DEFAULT 1,
    admin_enabled               TINYINT(1) NOT NULL DEFAULT 0,
    enforce_local_2fa           TINYINT(1) NOT NULL DEFAULT 0,
    disable_password_login      TINYINT(1) NOT NULL DEFAULT 0,
    issuer                      VARCHAR(512) NOT NULL DEFAULT '',
    authorization_endpoint      VARCHAR(512) NOT NULL DEFAULT '',
    token_endpoint              VARCHAR(512) NOT NULL DEFAULT '',
    userinfo_endpoint           VARCHAR(512) NOT NULL DEFAULT '',
    jwks_uri                    VARCHAR(512) NOT NULL DEFAULT '',
    end_session_endpoint        VARCHAR(512) NOT NULL DEFAULT '',
    client_id                   VARCHAR(256) NOT NULL DEFAULT '',
    client_secret               TEXT NOT NULL,
    scopes                      VARCHAR(512) NOT NULL DEFAULT 'openid email profile',
    email_claim                 VARCHAR(64) NOT NULL DEFAULT 'email',
    saml_idp_entity_id          VARCHAR(512) NOT NULL DEFAULT '',
    saml_sso_url                VARCHAR(512) NOT NULL DEFAULT '',
    saml_slo_url                VARCHAR(512) NOT NULL DEFAULT '',
    saml_idp_certs_pem          MEDIUMTEXT NOT NULL,
    saml_sp_cert_pem            TEXT NOT NULL,
    saml_sp_key_pem             MEDIUMTEXT NOT NULL,
    saml_name_id_format         VARCHAR(256) NOT NULL DEFAULT 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
    saml_email_attribute        VARCHAR(256) NOT NULL DEFAULT 'email',
    saml_sign_requests          TINYINT(1) NOT NULL DEFAULT 1,
    saml_want_assertions_signed TINYINT(1) NOT NULL DEFAULT 1,
    saml_metadata_url           VARCHAR(512) NOT NULL DEFAULT '',
    created_at                  BIGINT NOT NULL DEFAULT 0,
    updated_at                  BIGINT NOT NULL DEFAULT 0,
    UNIQUE KEY uq_sso_providers_slug (slug)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS sso_domain_bindings (
    id          BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    domain_id   INT UNSIGNED NOT NULL,
    provider_id BIGINT NOT NULL,
    enforce_sso TINYINT(1) NOT NULL DEFAULT 0,
    enabled     TINYINT(1) NOT NULL DEFAULT 1,
    created_at  BIGINT NOT NULL DEFAULT 0,
    updated_at  BIGINT NOT NULL DEFAULT 0,
    UNIQUE KEY uq_sso_domain_bindings_domain (domain_id),
    KEY idx_sso_bindings_provider (provider_id),
    CONSTRAINT fk_sso_bindings_domain
        FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE,
    CONSTRAINT fk_sso_bindings_provider
        FOREIGN KEY (provider_id) REFERENCES sso_providers(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS sso_auth_states (
    state_hash    VARCHAR(128) NOT NULL PRIMARY KEY,
    provider_id   BIGINT NOT NULL,
    target        VARCHAR(16) NOT NULL,
    request_id    VARCHAR(128) NOT NULL DEFAULT '',
    nonce         VARCHAR(128) NOT NULL DEFAULT '',
    code_verifier VARCHAR(128) NOT NULL DEFAULT '',
    redirect_uri  VARCHAR(512) NOT NULL DEFAULT '',
    next_path     VARCHAR(512) NOT NULL DEFAULT '',
    expires_at    BIGINT NOT NULL,
    KEY idx_sso_auth_states_expires (expires_at),
    CONSTRAINT fk_sso_states_provider
        FOREIGN KEY (provider_id) REFERENCES sso_providers(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS sso_assertion_replays (
    replay_key VARCHAR(128) NOT NULL PRIMARY KEY,
    expires_at BIGINT NOT NULL,
    KEY idx_sso_replays_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS sso_sessions (
    session_jti         VARCHAR(128) NOT NULL PRIMARY KEY,
    provider_id         BIGINT NOT NULL,
    target              VARCHAR(16) NOT NULL,
    user_id             INT UNSIGNED NOT NULL,
    user_email          VARCHAR(255) NOT NULL,
    saml_name_id        VARCHAR(512) NOT NULL DEFAULT '',
    saml_name_id_format VARCHAR(256) NOT NULL DEFAULT '',
    saml_session_index  VARCHAR(256) NOT NULL DEFAULT '',
    id_token_hint       MEDIUMTEXT NOT NULL,
    expires_at          BIGINT NOT NULL,
    created_at          BIGINT NOT NULL DEFAULT 0,
    KEY idx_sso_sessions_saml (provider_id, saml_name_id(191)),
    KEY idx_sso_sessions_expires (expires_at),
    CONSTRAINT fk_sso_sessions_provider
        FOREIGN KEY (provider_id) REFERENCES sso_providers(id) ON DELETE CASCADE,
    CONSTRAINT fk_sso_sessions_user
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
