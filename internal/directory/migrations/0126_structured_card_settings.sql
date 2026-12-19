-- Global operator policy for Webmail schema.org structured email cards.
CREATE TABLE IF NOT EXISTS structured_card_settings (
    id                     TINYINT UNSIGNED NOT NULL PRIMARY KEY CHECK (id = 1),
    enabled                TINYINT(1) NOT NULL DEFAULT 1,
    allow_jsonld           TINYINT(1) NOT NULL DEFAULT 1,
    allow_microdata        TINYINT(1) NOT NULL DEFAULT 1,
    require_auth_pass      TINYINT(1) NOT NULL DEFAULT 0,
    allow_external_actions TINYINT(1) NOT NULL DEFAULT 1,
    max_cards_per_message  INT NOT NULL DEFAULT 4,
    max_html_bytes         INT NOT NULL DEFAULT 524288,
    updated_at             BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
