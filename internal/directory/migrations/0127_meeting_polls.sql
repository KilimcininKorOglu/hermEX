-- Meeting polls (FindTime) policy settings, polls, slots, participants, and votes.
CREATE TABLE IF NOT EXISTS meeting_poll_settings (
    id                        TINYINT UNSIGNED NOT NULL PRIMARY KEY CHECK (id = 1),
    enabled                   TINYINT(1) NOT NULL DEFAULT 1,
    allow_external_voters     TINYINT(1) NOT NULL DEFAULT 1,
    allow_open_voting         TINYINT(1) NOT NULL DEFAULT 1,
    allow_calendar_holds      TINYINT(1) NOT NULL DEFAULT 1,
    allow_auto_schedule       TINYINT(1) NOT NULL DEFAULT 1,
    max_active_polls_per_user INT NOT NULL DEFAULT 50,
    max_slots_per_poll        INT NOT NULL DEFAULT 15,
    max_participants_per_poll INT NOT NULL DEFAULT 50,
    default_expiry_days       INT NOT NULL DEFAULT 14,
    updated_at                BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS meeting_polls (
    id                VARCHAR(40) NOT NULL PRIMARY KEY,
    token             VARCHAR(64) NOT NULL UNIQUE,
    organizer_email   VARCHAR(255) NOT NULL,
    title             VARCHAR(255) NOT NULL,
    description       TEXT NOT NULL,
    location          VARCHAR(255) NOT NULL,
    duration_minutes  INT NOT NULL DEFAULT 30,
    timezone          VARCHAR(64) NOT NULL DEFAULT 'UTC',
    status            VARCHAR(24) NOT NULL DEFAULT 'open',
    hold_slots        TINYINT(1) NOT NULL DEFAULT 0,
    auto_schedule     TINYINT(1) NOT NULL DEFAULT 0,
    allow_open_voting TINYINT(1) NOT NULL DEFAULT 0,
    winning_slot_id   BIGINT NOT NULL DEFAULT 0,
    final_event_id    BIGINT NOT NULL DEFAULT 0,
    expires_at        BIGINT NOT NULL DEFAULT 0,
    created_at        BIGINT NOT NULL DEFAULT 0,
    updated_at        BIGINT NOT NULL DEFAULT 0,
    INDEX idx_meeting_polls_org (organizer_email, status, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS meeting_poll_slots (
    id            BIGINT AUTO_INCREMENT PRIMARY KEY,
    poll_id       VARCHAR(40) NOT NULL,
    start_at      BIGINT NOT NULL,
    end_at        BIGINT NOT NULL,
    hold_event_id BIGINT NOT NULL DEFAULT 0,
    UNIQUE KEY uq_poll_slot_span (poll_id, start_at, end_at),
    INDEX idx_poll_slots_poll (poll_id, start_at),
    CONSTRAINT fk_poll_slots_poll FOREIGN KEY (poll_id) REFERENCES meeting_polls(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS meeting_poll_participants (
    id          BIGINT AUTO_INCREMENT PRIMARY KEY,
    poll_id     VARCHAR(40) NOT NULL,
    email       VARCHAR(255) NOT NULL,
    name        VARCHAR(255) NOT NULL DEFAULT '',
    required    TINYINT(1) NOT NULL DEFAULT 1,
    voter_token VARCHAR(64) NOT NULL UNIQUE,
    invited_at  BIGINT NOT NULL DEFAULT 0,
    UNIQUE KEY uq_poll_participant (poll_id, email),
    INDEX idx_poll_part_poll (poll_id),
    CONSTRAINT fk_poll_part_poll FOREIGN KEY (poll_id) REFERENCES meeting_polls(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS meeting_poll_votes (
    id             BIGINT AUTO_INCREMENT PRIMARY KEY,
    poll_id        VARCHAR(40) NOT NULL,
    slot_id        BIGINT NOT NULL,
    participant_id BIGINT NOT NULL,
    vote           VARCHAR(16) NOT NULL,
    updated_at     BIGINT NOT NULL DEFAULT 0,
    UNIQUE KEY uq_poll_vote (slot_id, participant_id),
    INDEX idx_poll_votes_poll (poll_id),
    CONSTRAINT fk_poll_votes_poll FOREIGN KEY (poll_id) REFERENCES meeting_polls(id) ON DELETE CASCADE,
    CONSTRAINT fk_poll_votes_slot FOREIGN KEY (slot_id) REFERENCES meeting_poll_slots(id) ON DELETE CASCADE,
    CONSTRAINT fk_poll_votes_part FOREIGN KEY (participant_id) REFERENCES meeting_poll_participants(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
