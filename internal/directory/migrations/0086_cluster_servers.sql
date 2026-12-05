CREATE TABLE IF NOT EXISTS servers (
  id                  TINYINT UNSIGNED NOT NULL PRIMARY KEY,
  name                VARCHAR(64) NOT NULL,
  hostname            VARCHAR(255) NOT NULL DEFAULT '',
  internal_http_url   VARCHAR(255) NOT NULL DEFAULT '',
  internal_imap_addr  VARCHAR(128) NOT NULL DEFAULT '',
  internal_pop3_addr  VARCHAR(128) NOT NULL DEFAULT '',
  internal_sieve_addr VARCHAR(128) NOT NULL DEFAULT '',
  internal_smtp_addr  VARCHAR(128) NOT NULL DEFAULT '',
  internal_lmtp_addr  VARCHAR(128) NOT NULL DEFAULT '',
  enabled             TINYINT(1) NOT NULL DEFAULT 1,
  is_default          TINYINT(1) NOT NULL DEFAULT 0,
  weight              INT UNSIGNED NOT NULL DEFAULT 100,
  notes               VARCHAR(512) NOT NULL DEFAULT '',
  updated_at          BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT IGNORE INTO servers (id, name, hostname, enabled, is_default, weight, notes, updated_at)
VALUES (0, 'primary', 'localhost', 1, 1, 100, 'Default local pod', UNIX_TIMESTAMP());
