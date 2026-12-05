-- user_webauthn_handles maps each account to an opaque random user handle
-- (WebAuthn §5.4.3 PublicKeyCredentialUserEntity.id) containing no PII.
CREATE TABLE IF NOT EXISTS user_webauthn_handles (
	user_id    INT UNSIGNED NOT NULL,
	handle     VARBINARY(64) NOT NULL,
	created_at BIGINT NOT NULL,
	PRIMARY KEY (user_id),
	UNIQUE KEY uq_user_webauthn_handle (handle),
	CONSTRAINT user_webauthn_handles_user_fk FOREIGN KEY (user_id)
		REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- user_webauthn_credentials holds registered FIDO2/WebAuthn passkeys and
-- security keys bound to an account. Each credential is isolated to a single
-- user account; duplicate credential IDs across accounts are forbidden.
CREATE TABLE IF NOT EXISTS user_webauthn_credentials (
	id                 BIGINT NOT NULL AUTO_INCREMENT,
	user_id            INT UNSIGNED NOT NULL,
	credential_id      VARBINARY(1024) NOT NULL,
	credential_id_hash CHAR(64) CHARACTER SET ascii NOT NULL,
	public_key         BLOB NOT NULL,
	alg                INT NOT NULL,
	aaguid             BINARY(16) NOT NULL,
	sign_count         INT UNSIGNED NOT NULL DEFAULT 0,
	name               VARCHAR(64) NOT NULL,
	transports         VARCHAR(128) NOT NULL DEFAULT '',
	backup_eligible    TINYINT NOT NULL DEFAULT 0,
	backup_state       TINYINT NOT NULL DEFAULT 0,
	rp_id              VARCHAR(255) NOT NULL,
	created_at         BIGINT NOT NULL,
	last_used_at       BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (id),
	UNIQUE KEY uq_webauthn_cred_hash (credential_id_hash),
	INDEX idx_webauthn_cred_user (user_id),
	CONSTRAINT user_webauthn_credentials_user_fk FOREIGN KEY (user_id)
		REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- webauthn_challenges stores short-lived, single-use ceremony challenges across
-- daemon restarts and workers. Consuming a challenge deletes it atomically.
CREATE TABLE IF NOT EXISTS webauthn_challenges (
	id         CHAR(64) CHARACTER SET ascii NOT NULL,
	user_id    INT UNSIGNED NOT NULL DEFAULT 0,
	purpose    VARCHAR(32) CHARACTER SET ascii NOT NULL,
	rp_id      VARCHAR(255) NOT NULL,
	origin     VARCHAR(255) NOT NULL,
	challenge  VARCHAR(128) CHARACTER SET ascii NOT NULL,
	expires_at BIGINT NOT NULL,
	PRIMARY KEY (id),
	INDEX idx_webauthn_challenges_exp (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
