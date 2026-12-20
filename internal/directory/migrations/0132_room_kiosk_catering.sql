-- Meeting room kiosk display, check-in/auto-release tracking, catering catalog, and linked equipment/service requests.
CREATE TABLE IF NOT EXISTS room_kiosk_settings (
    id                          TINYINT UNSIGNED NOT NULL PRIMARY KEY CHECK (id = 1),
    enabled                     TINYINT(1) NOT NULL DEFAULT 1,
    default_checkin_open_min    INT NOT NULL DEFAULT 10,
    default_auto_release_min    INT NOT NULL DEFAULT 15,
    default_hide_private        TINYINT(1) NOT NULL DEFAULT 1,
    default_book_now_max_min    INT NOT NULL DEFAULT 60,
    allow_service_requests      TINYINT(1) NOT NULL DEFAULT 1,
    notify_organizer_on_release TINYINT(1) NOT NULL DEFAULT 1,
    catering_notify_email       VARCHAR(255) NOT NULL DEFAULT '',
    updated_at                  BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS room_kiosk_configs (
    room_email                  VARCHAR(255) NOT NULL PRIMARY KEY,
    slug                        VARCHAR(64) NOT NULL UNIQUE,
    kiosk_token                 VARCHAR(64) NOT NULL UNIQUE,
    kiosk_enabled               TINYINT(1) NOT NULL DEFAULT 1,
    pin_hash                    VARCHAR(255) NOT NULL DEFAULT '',
    location_label              VARCHAR(255) NOT NULL DEFAULT '',
    floor                       VARCHAR(64) NOT NULL DEFAULT '',
    building                    VARCHAR(128) NOT NULL DEFAULT '',
    built_in_amenities_json     TEXT NOT NULL,
    linked_equipment_json       TEXT NOT NULL,
    checkin_required            TINYINT(1) NOT NULL DEFAULT 1,
    checkin_open_minutes        INT NOT NULL DEFAULT 0,
    auto_release_minutes        INT NOT NULL DEFAULT 0,
    hide_private_subjects       TINYINT(1) NOT NULL DEFAULT 1,
    book_now_max_minutes        INT NOT NULL DEFAULT 0,
    notify_organizer_on_release TINYINT(1) NOT NULL DEFAULT 1,
    catering_notify_email       VARCHAR(255) NOT NULL DEFAULT '',
    updated_at                  BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS room_meeting_checkins (
    id                BIGINT AUTO_INCREMENT PRIMARY KEY,
    room_email        VARCHAR(255) NOT NULL,
    ical_uid          VARCHAR(255) NOT NULL,
    occurrence_start  BIGINT NOT NULL,
    occurrence_end    BIGINT NOT NULL DEFAULT 0,
    organizer_email   VARCHAR(255) NOT NULL DEFAULT '',
    subject           VARCHAR(255) NOT NULL DEFAULT '',
    status            VARCHAR(24) NOT NULL DEFAULT 'checked_in',
    actor             VARCHAR(255) NOT NULL DEFAULT '',
    checked_in_at     BIGINT NOT NULL DEFAULT 0,
    released_at       BIGINT NOT NULL DEFAULT 0,
    updated_at        BIGINT NOT NULL DEFAULT 0,
    UNIQUE KEY uq_room_meeting_occ (room_email, ical_uid, occurrence_start),
    INDEX idx_rmc_room_start (room_email, occurrence_start DESC)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS catering_catalog_items (
    id                   BIGINT AUTO_INCREMENT PRIMARY KEY,
    domain_id            BIGINT NOT NULL DEFAULT 0,
    name                 VARCHAR(128) NOT NULL,
    category             VARCHAR(64) NOT NULL DEFAULT 'beverage',
    unit                 VARCHAR(32) NOT NULL DEFAULT 'unit',
    description          VARCHAR(512) NOT NULL DEFAULT '',
    default_notify_email VARCHAR(255) NOT NULL DEFAULT '',
    active               TINYINT(1) NOT NULL DEFAULT 1,
    sort_order           INT NOT NULL DEFAULT 0,
    created_at           BIGINT NOT NULL DEFAULT 0,
    updated_at           BIGINT NOT NULL DEFAULT 0,
    INDEX idx_cci_domain_active (domain_id, active, sort_order)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS room_service_requests (
    id               BIGINT AUTO_INCREMENT PRIMARY KEY,
    room_email       VARCHAR(255) NOT NULL,
    event_uid        VARCHAR(128) NOT NULL DEFAULT '',
    ical_uid         VARCHAR(255) NOT NULL DEFAULT '',
    occurrence_start BIGINT NOT NULL DEFAULT 0,
    occurrence_end   BIGINT NOT NULL DEFAULT 0,
    requester_email  VARCHAR(255) NOT NULL DEFAULT '',
    request_type     VARCHAR(24) NOT NULL DEFAULT 'catering',
    catering_item_id BIGINT NOT NULL DEFAULT 0,
    item_name        VARCHAR(255) NOT NULL DEFAULT '',
    equipment_email  VARCHAR(255) NOT NULL DEFAULT '',
    quantity         INT NOT NULL DEFAULT 1,
    notes            VARCHAR(512) NOT NULL DEFAULT '',
    status           VARCHAR(24) NOT NULL DEFAULT 'requested',
    notify_email     VARCHAR(255) NOT NULL DEFAULT '',
    created_at       BIGINT NOT NULL DEFAULT 0,
    updated_at       BIGINT NOT NULL DEFAULT 0,
    INDEX idx_rsr_room_occ (room_email, ical_uid, occurrence_start),
    INDEX idx_rsr_requester (requester_email, created_at DESC),
    INDEX idx_rsr_status (status, created_at DESC)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
