-- Exchange voting buttons (PidLidVerbStream) policy, tracked messages, and aggregated responses.
CREATE TABLE IF NOT EXISTS voting_button_settings (
    id                     TINYINT UNSIGNED NOT NULL PRIMARY KEY CHECK (id = 1),
    enabled                TINYINT(1) NOT NULL DEFAULT 1,
    allow_custom_options   TINYINT(1) NOT NULL DEFAULT 1,
    allow_external_tnef    TINYINT(1) NOT NULL DEFAULT 0,
    allow_response_comment TINYINT(1) NOT NULL DEFAULT 1,
    max_options            INT NOT NULL DEFAULT 10,
    max_option_length      INT NOT NULL DEFAULT 40,
    max_comment_length     INT NOT NULL DEFAULT 500,
    updated_at             BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS voting_messages (
    id                  VARCHAR(40) NOT NULL PRIMARY KEY,
    internet_message_id VARCHAR(255) NOT NULL,
    conversation_id     VARCHAR(64) NOT NULL DEFAULT '',
    organizer_email     VARCHAR(255) NOT NULL,
    subject             VARCHAR(512) NOT NULL DEFAULT '',
    options_json        TEXT NOT NULL,
    send_behavior       INT NOT NULL DEFAULT 2,
    sent_message_id     BIGINT NOT NULL DEFAULT 0,
    recipients_json     TEXT NOT NULL,
    created_at          BIGINT NOT NULL DEFAULT 0,
    updated_at          BIGINT NOT NULL DEFAULT 0,
    UNIQUE KEY uq_voting_msg_org_mid (organizer_email, internet_message_id),
    INDEX idx_voting_msg_org_conv (organizer_email, conversation_id),
    INDEX idx_voting_msg_org_time (organizer_email, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS voting_responses (
    id                BIGINT AUTO_INCREMENT PRIMARY KEY,
    voting_message_id VARCHAR(40) NOT NULL,
    voter_email       VARCHAR(255) NOT NULL,
    option_id         INT NOT NULL,
    option_label      VARCHAR(128) NOT NULL,
    comment           TEXT NOT NULL,
    source            VARCHAR(24) NOT NULL DEFAULT 'webmail',
    responded_at      BIGINT NOT NULL DEFAULT 0,
    updated_at        BIGINT NOT NULL DEFAULT 0,
    UNIQUE KEY uq_voting_resp_voter (voting_message_id, voter_email),
    INDEX idx_voting_resp_msg (voting_message_id, responded_at),
    CONSTRAINT fk_voting_resp_msg FOREIGN KEY (voting_message_id) REFERENCES voting_messages(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
