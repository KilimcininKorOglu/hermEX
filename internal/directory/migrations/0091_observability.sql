-- Observability: Prometheus /metrics settings, OpenTelemetry OTLP configuration,
-- threshold-based alert targets, alert rules, rule-target bindings, and alert history.

CREATE TABLE IF NOT EXISTS observability_settings (
    id                           TINYINT NOT NULL PRIMARY KEY DEFAULT 1,
    metrics_enabled              TINYINT(1) NOT NULL DEFAULT 1,
    metrics_domain_labels        TINYINT(1) NOT NULL DEFAULT 0,
    metrics_bearer_hash          VARCHAR(64) NOT NULL DEFAULT '',
    metrics_bearer_prefix        VARCHAR(16) NOT NULL DEFAULT '',
    otel_enabled                 TINYINT(1) NOT NULL DEFAULT 0,
    otel_endpoint                VARCHAR(512) NOT NULL DEFAULT '',
    otel_headers_enc             TEXT NOT NULL,
    otel_sample_rate             DOUBLE NOT NULL DEFAULT 0.1,
    otel_service_prefix          VARCHAR(64) NOT NULL DEFAULT 'hermex',
    otel_insecure                TINYINT(1) NOT NULL DEFAULT 0,
    otel_allow_internal          TINYINT(1) NOT NULL DEFAULT 0,
    alert_eval_interval_sec      INT NOT NULL DEFAULT 30,
    alert_history_retention_days INT NOT NULL DEFAULT 30,
    updated_at                   BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS alert_targets (
    id                 BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    name               VARCHAR(128) NOT NULL,
    kind               VARCHAR(32) NOT NULL,
    enabled            TINYINT(1) NOT NULL DEFAULT 1,
    url                VARCHAR(1024) NOT NULL DEFAULT '',
    secret_enc         TEXT NOT NULL,
    email_to           VARCHAR(512) NOT NULL DEFAULT '',
    allow_internal     TINYINT(1) NOT NULL DEFAULT 0,
    custom_headers_enc TEXT NOT NULL,
    created_at         BIGINT NOT NULL DEFAULT 0,
    updated_at         BIGINT NOT NULL DEFAULT 0,
    UNIQUE KEY uq_alert_targets_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS alert_rules (
    id                BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    name              VARCHAR(128) NOT NULL,
    metric            VARCHAR(64) NOT NULL,
    operator          VARCHAR(8) NOT NULL DEFAULT 'gte',
    threshold         DOUBLE NOT NULL DEFAULT 1,
    window_seconds    INT NOT NULL DEFAULT 300,
    cooldown_seconds  INT NOT NULL DEFAULT 900,
    severity          VARCHAR(16) NOT NULL DEFAULT 'warning',
    enabled           TINYINT(1) NOT NULL DEFAULT 1,
    notify_resolved   TINYINT(1) NOT NULL DEFAULT 1,
    state             VARCHAR(16) NOT NULL DEFAULT 'ok',
    last_value        DOUBLE NOT NULL DEFAULT 0,
    last_summary      VARCHAR(512) NOT NULL DEFAULT '',
    last_evaluated_at BIGINT NOT NULL DEFAULT 0,
    firing_since      BIGINT NOT NULL DEFAULT 0,
    last_notified_at  BIGINT NOT NULL DEFAULT 0,
    created_at        BIGINT NOT NULL DEFAULT 0,
    updated_at        BIGINT NOT NULL DEFAULT 0,
    UNIQUE KEY uq_alert_rules_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS alert_rule_targets (
    rule_id   BIGINT NOT NULL,
    target_id BIGINT NOT NULL,
    PRIMARY KEY (rule_id, target_id),
    KEY idx_alert_rule_targets_target (target_id),
    CONSTRAINT fk_alert_rule_targets_rule
        FOREIGN KEY (rule_id) REFERENCES alert_rules(id) ON DELETE CASCADE,
    CONSTRAINT fk_alert_rule_targets_target
        FOREIGN KEY (target_id) REFERENCES alert_targets(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS alert_events (
    id             BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    rule_id        BIGINT NOT NULL DEFAULT 0,
    rule_name      VARCHAR(128) NOT NULL,
    metric         VARCHAR(64) NOT NULL,
    severity       VARCHAR(16) NOT NULL,
    status         VARCHAR(16) NOT NULL,
    value          DOUBLE NOT NULL DEFAULT 0,
    threshold      DOUBLE NOT NULL DEFAULT 0,
    summary        VARCHAR(512) NOT NULL DEFAULT '',
    target_id      BIGINT NOT NULL DEFAULT 0,
    target_name    VARCHAR(128) NOT NULL DEFAULT '',
    delivery_ok    TINYINT(1) NOT NULL DEFAULT 1,
    delivery_error VARCHAR(512) NOT NULL DEFAULT '',
    occurred_at    BIGINT NOT NULL,
    KEY idx_alert_events_occurred (occurred_at),
    KEY idx_alert_events_rule (rule_id, occurred_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
