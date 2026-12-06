---
id: observability-metrics-tracing-alerts
title: Observability (Prometheus Metrics, OpenTelemetry & Alerts)
sidebar_label: Observability & Alerts
sidebar_position: 11
description: Configure Prometheus /metrics and federated /admin/metrics scraping, Grafana PromQL dashboards, OpenTelemetry OTLP/HTTP distributed tracing with W3C Trace Context, and threshold-based webhook/email alert notifications.
keywords: [hermEX Prometheus, OpenTelemetry, OTLP, W3C Trace Context, Grafana, Alertmanager, HMAC webhook, metrics, observability, alerting]
---

# Observability (Prometheus Metrics, OpenTelemetry & Alerts)

hermEX provides native **Prometheus metrics** exposition, **OpenTelemetry (OTLP/HTTP)** distributed tracing with **W3C Trace Context** propagation, and DB-backed **threshold alert rules** with signed webhook and email dispatch. All configuration lives in MariaDB (`observability_settings`, `alert_targets`, `alert_rules`, `alert_events`) and reloads dynamically across every daemon without a restart.

---

## Architecture & Collection Modes

| Surface | Path & Binding | Authentication | Scope |
|---|---|---|---|
| **Per-Daemon `/metrics`** | Bare-metal loopback `127.0.0.1:8701..8714/metrics`<br/>Docker internal `:8090/metrics` | None (loopback / internal pod network only) | Process Go/runtime collectors + daemon `hermex_*` instrumentation |
| **Federated `/admin/metrics`** | Admin Panel `GET /admin/metrics` | Bearer token (`hxm_...`), HTTP Basic Auth, or session cookie with `SystemAdmin` / `SystemAdminRO` | All registered cluster daemons (local + remote pods via internal bridge) + cluster gauges (health, relay queue, TLS expiry, alerts, mailbox failures) |
| **OpenTelemetry Traces** | `OTLP/HTTP` (`POST .../v1/traces`, protobuf over HTTP/HTTPS) | Custom encrypted headers (`Authorization`, API key) + SSRF validation | Every daemon initializes a tracer provider, propagates `traceparent` / `tracestate`, correlates `X-Request-Id` and `trace_id` in structured logs |
| **Alert Evaluation & Hooks** | Background evaluator (`hermex-admin serve`) with advisory lock + CLI/MCP/UI triggers | HMAC-SHA256 (`X-Hermex-Timestamp` + `X-Hermex-Signature-256`) + SSRF guard | Evaluates 9 cluster metrics; delivers `firing`, `resolved`, and `test` notifications |

### Loopback Port Reference (Bare Metal)

| Daemon | Loopback Health & `/metrics` Port |
|---|---|
| `mta` / `imap` / `pop3` | `8701` / `8702` / `8703` |
| `webmail` / `dav` / `activesync` | `8704` / `8705` / `8706` |
| `ews` / `mapi` / `notify` | `8707` / `8708` / `8709` |
| `gateway` / `admin` / `fetchmail` | `8710` / `8711` / `8712` |
| `sieve` / `jmap` | `8713` / `8714` |

---

## Prometheus Configuration

### 1. Generate a Metrics Bearer Token

Enable the federated `/admin/metrics` endpoint and rotate a one-time Bearer token in the Admin Panel (**System -> Observability & Alerts**) or with the CLI:

```bash
hermex-admin --config /etc/hermex/config.json set-observability-settings --metrics-enabled=on
hermex-admin --config /etc/hermex/config.json rotate-metrics-token
```

Save the returned `hxm_...` plaintext token into a root/prometheus-readable secret file, for example `/etc/prometheus/hermex_metrics_token`.

### 2. Example `prometheus.yml` Scrape Config

Using `/admin/metrics` scrapes all 14 services and cluster-wide gauges through a single HTTPS job:

```yaml
global:
  scrape_interval: 30s
  evaluation_interval: 30s

scrape_configs:
  - job_name: "hermex-cluster"
    scheme: https
    metrics_path: /admin/metrics
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/hermex_metrics_token
    static_configs:
      - targets:
          - admin.example.com:443
    relabel_configs:
      - target_label: cluster
        replacement: production
```

For multi-target direct scraping inside an internal private network or Docker Compose network, Prometheus can also scrape each daemon's `:8090/metrics` (or `127.0.0.1:8701..8714/metrics` on the host) directly without Bearer credentials.

### Core `hermex_*` Metrics Catalog

| Metric Name | Type | Labels | Description |
|---|---|---|---|
| `hermex_build_info` | Gauge | `service`, `version`, `commit` | Running build metadata for each daemon |
| `hermex_daemon_up` | Gauge | `service`, `node_id`, `status` | Cluster probe status (`1` = Up, `0` = Degraded/Down) |
| `hermex_daemon_health_latency_seconds` | Gauge | `service`, `node_id` | `/healthz` probe round-trip latency |
| `hermex_http_requests_total` | Counter | `subsystem`, `method`, `status_class`, `service`, `node_id` | HTTP requests grouped by status class (`2xx`, `4xx`, `5xx`) |
| `hermex_http_request_duration_seconds` | Histogram | `subsystem`, `method`, `service`, `node_id` | HTTP latency buckets (`5ms` to `10s`) |
| `hermex_http_requests_in_flight` | Gauge | `subsystem`, `service`, `node_id` | Active HTTP requests |
| `hermex_http_rate_limited_total` | Counter | `subsystem`, `service`, `node_id` | Requests rejected with HTTP `429` |
| `hermex_gateway_upstream_errors_total` | Counter | `route`, `service`, `node_id` | Reverse-proxy backend errors at the gateway |
| `hermex_tcp_connections_active` | Gauge | `protocol`, `service`, `node_id` | Active client TCP sessions (`smtp`, `imap`, `pop3`, `sieve`) |
| `hermex_tcp_connections_total` | Counter | `protocol`, `outcome`, `service`, `node_id` | Accepted / completed TCP connections |
| `hermex_auth_failures_total` | Counter | `subsystem`, `service`, `node_id` | Authentication failures seen by rate/lockout guards |
| `hermex_auth_lockouts_total` | Counter | `subsystem`, `service`, `node_id` | Brute-force lockouts triggered |
| `hermex_smtp_messages_total` | Counter | `result`, `service`, `node_id` | SMTP inbound and submission transaction results |
| `hermex_mta_deliveries_total` | Counter | `result`, `service`, `node_id` | Local mailbox deliveries (`ok`, `fail`) |
| `hermex_relay_deliveries_total` | Counter | `result`, `service`, `node_id` | Outbound relay worker outcomes |
| `hermex_antispam_verdicts_total` | Counter | `verdict`, `spf`, `dkim`, `dmarc`, `service`, `node_id` | Antispam classifications with authentication results |
| `hermex_av_scans_total` | Counter | `result`, `service`, `node_id` | ClamAV scan results |
| `hermex_mailbox_failures_total` | Counter | `service`, `node_id` | Unusable mailbox database errors |
| `hermex_log_dropped_total` | Counter | `kind`, `service`, `node_id` | Central log drops or local spill fallbacks |
| `hermex_relay_queue_messages` | Gauge | `state` | Relay queue counts (`pending`, `deferred`, `interrupted`, `held`, `total`) |
| `hermex_relay_queue_oldest_seconds` | Gauge | `node_id` | Age in seconds of oldest queued message |
| `hermex_tls_cert_expiry_seconds` | Gauge | `name` | Seconds remaining before stored TLS certificate expiry |
| `hermex_alert_rules_total` | Gauge | `enabled` | Configured alert rules by enabled state |
| `hermex_alerts_firing` | Gauge | `scope` | Currently firing threshold rules |
| `hermex_mailbox_failures_recent` | Gauge | `window` | Unusable mailbox events in the last `24h` |
| `hermex_domain_mail_total` | Counter | `domain`, `direction`, `result`, `service`, `node_id` | Optional opt-in per-domain mail flow counter (enabled via `metrics_domain_labels=true`) |

### Useful Grafana PromQL Queries

```promql
# Unhealthy daemons across the cluster
hermex_daemon_up == 0

# HTTP 5xx error ratio per subsystem over 5m
sum by (subsystem) (rate(hermex_http_requests_total{status_class="5xx"}[5m]))
  /
clamp_min(sum by (subsystem) (rate(hermex_http_requests_total[5m])), 1)

# 95th percentile HTTP request latency by subsystem
histogram_quantile(0.95, sum by (le, subsystem) (rate(hermex_http_request_duration_seconds_bucket[5m])))

# Relay deferred + held backlog
sum by (state) (hermex_relay_queue_messages{state=~"deferred|held|pending"})

# Soonest TLS certificate expiry in days
min(hermex_tls_cert_expiry_seconds) / 86400
```

---

## OpenTelemetry Distributed Tracing (OTLP/HTTP)

### 1. Example OTel Collector Receiver Configuration

Configure your OpenTelemetry Collector (for Jaeger, Grafana Tempo, or ClickHouse) with an `otlphttp` receiver:

```yaml
receivers:
  otlp:
    protocols:
      http:
        endpoint: 0.0.0.0:4318

exporters:
  otlp/tempo:
    endpoint: tempo.monitoring.svc.cluster.local:4317
    tls:
      insecure: true

service:
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [otlp/tempo]
```

### 2. Enable OTLP Export in hermEX

Every hermEX HTTP service accepts inbound W3C `traceparent` / `tracestate` headers, propagates them through `gateway` reverse-proxy routes and `podbridge` cluster calls, and records `trace_id` alongside `X-Request-Id` in central logs.

Use HTTPS for public collectors, or enable `--otel-allow-internal=on` (and `--otel-insecure=on` only over trusted private/loopback links) for an internal collector:

```bash
hermex-admin --config /etc/hermex/config.json set-observability-settings \
  --otel-enabled=on \
  --otel-endpoint=https://otel-collector.example.com/v1/traces \
  --otel-service-prefix=hermex-prod \
  --otel-sample-rate=0.25 \
  --otel-headers='Authorization: Bearer otel-ingest-token'
```

Verify connectivity immediately from the Admin UI (**Send test span**), CLI (`hermex-admin ...` / MCP `test_otlp`), or API (`POST /admin/observability/otel/test`).

---

## Threshold Alert Rules & Webhooks

### Supported Rule Metrics

| Metric Key | Evaluation Source | Example Rule (`operator threshold`) |
|---|---|---|
| `daemon_down` | Cluster `/healthz` probes (count of `Down` or `Degraded` daemons) | `gt 0` (critical) |
| `mailq_total` | Outbound MariaDB relay queue total | `gt 500` (warning) |
| `mailq_held` | Held relay messages waiting intervention | `gt 0` (warning) |
| `mailq_oldest_seconds` | Age in seconds of oldest queued message | `gt 1800` (critical) |
| `tls_cert_expiry_days` | Minimum days left across stored TLS certificates (`9999` if none stored) | `lt 14` (warning) |
| `auth_lockouts_recent` | Recent `auth.throttled` / `auth.lockout` central log events | `gt 20` (warning) |
| `log_spill_active` | Active log spill counters/events when central log store is unreachable | `gt 0` (critical) |
| `mailbox_failures_recent` | Recent `delivery.mailbox_unusable` events | `gt 0` (critical) |
| `av_errors_recent` | Recent `av.scanner.unavailable` / `av.scanner.error` events | `gt 5` (warning) |

### Supported Notification Targets

| Kind | Configuration | Notes |
|---|---|---|
| `webhook` | `url`, optional `secret`, optional `custom_headers`, `allow_internal` | JSON payload signed with `X-Hermex-Timestamp` and `X-Hermex-Signature-256` (`sha256=HMAC_SHA256(secret, "<unix_ts>." + raw_body)`) |
| `alertmanager` | `url` (Prometheus Alertmanager `/api/v2/alerts`), optional headers | Sends Alertmanager v2 array payload with labels and annotations |
| `slack` | Incoming webhook `url` | Formatted summary attachment |
| `discord` | Discord webhook `url` | Embedded severity card |
| `email` | `email_to` recipient address | Sent via built-in MTA/relay delivery |

### Example: Creating Targets & Rules via CLI

```bash
# 1. Create an HMAC-signed webhook target (external URL requires allow_internal=off)
hermex-admin --config /etc/hermex/config.json create-alert-target \
  --name=OpsWebhook \
  --kind=webhook \
  --url=https://hooks.example.com/hermex-alerts \
  --secret=super-strong-hmac-secret

# 2. Send a synthetic test notification
hermex-admin --config /etc/hermex/config.json test-alert-target 1

# 3. Create threshold rules (leave --targets empty to notify all enabled targets)
hermex-admin --config /etc/hermex/config.json create-alert-rule \
  --name="Daemon Down" \
  --metric=daemon_down \
  --operator=gt \
  --threshold=0 \
  --severity=critical \
  --cooldown=300 \
  --targets=1

hermex-admin --config /etc/hermex/config.json create-alert-rule \
  --name="TLS Certificate Expiring Soon" \
  --metric=tls_cert_expiry_days \
  --operator=lt \
  --threshold=14 \
  --severity=warning \
  --cooldown=86400 \
  --targets=1

# 4. Run manual evaluation and inspect recent events
hermex-admin --config /etc/hermex/config.json evaluate-alerts
hermex-admin --config /etc/hermex/config.json list-alert-events --limit=20
```

### Verifying Webhook Signatures (`webhook` targets)

Every `webhook` HTTP POST includes `X-Hermex-Event` (`alert.firing`, `alert.resolved`, or `alert.test`), `X-Hermex-Timestamp` (Unix seconds), and `X-Hermex-Signature-256` (`sha256=<hex>`). Verify signatures on your receiver before trusting payloads:

```python
import hmac
import hashlib
import time

def verify_hermex_signature(secret: str, timestamp_header: str, sig_header: str, raw_body: bytes) -> bool:
    if abs(time.time() - int(timestamp_header)) > 300:
        return False
    signed = timestamp_header.encode("utf-8") + b"." + raw_body
    expected = "sha256=" + hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig_header)
```

---

## CLI & MCP Tool Reference

All observability operations share 1:1 parity across the Admin Web UI, REST API (`/admin/observability/*`, `/admin/alerts/*`, `/admin/metrics`), CLI (`hermex-admin`), and MCP (`/admin/mcp`, requires `SystemAdmin` write or read token):

| Operation | CLI Command | MCP Tool (`Scope`) |
|---|---|---|
| Read observability settings | `show-observability-settings` | `show_observability_settings` (`read`) |
| Update metrics / OTLP settings | `set-observability-settings` | `set_observability_settings` (`read_write`) |
| Rotate `/admin/metrics` token | `rotate-metrics-token` | `rotate_metrics_token` (`read_write`) |
| Revoke `/admin/metrics` token | `revoke-metrics-token` | `revoke_metrics_token` (`read_write`) |
| Test OTLP trace export | Admin UI / API `POST /otel/test` | `test_otlp` (`read_write`) |
| List alert targets | `list-alert-targets` | `list_alert_targets` (`read`) |
| Create / Update / Delete target | `create-alert-target`, `update-alert-target`, `delete-alert-target` | `create_alert_target`, `update_alert_target`, `delete_alert_target` (`read_write`) |
| Dispatch test notification | `test-alert-target <id>` | `test_alert_target` (`read_write`) |
| List alert rules | `list-alert-rules` | `list_alert_rules` (`read`) |
| Create / Update / Delete rule | `create-alert-rule`, `update-alert-rule`, `delete-alert-rule` | `create_alert_rule`, `update_alert_rule`, `delete_alert_rule` (`read_write`) |
| Evaluate rules immediately | `evaluate-alerts` | `evaluate_alerts` (`read_write`) |
| List alert event history | `list-alert-events` | `list_alert_events` (`read`) |
