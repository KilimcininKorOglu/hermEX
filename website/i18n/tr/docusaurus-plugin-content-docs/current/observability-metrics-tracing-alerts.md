---
id: observability-metrics-tracing-alerts
title: Gözlemlenebilirlik (Prometheus Metrics, OpenTelemetry ve Alarmlar)
sidebar_label: Gözlemlenebilirlik ve Alarmlar
sidebar_position: 11
description: hermEX üzerinde Prometheus /metrics ve birleşik /admin/metrics scrape yapılandırması, Grafana PromQL panoları, OpenTelemetry OTLP/HTTP distributed tracing ve HMAC-SHA256 webhook/e-posta alarm kuralları.
keywords: [hermEX Prometheus, OpenTelemetry, OTLP, W3C Trace Context, Grafana, Alertmanager, HMAC webhook, metrics, gözlemlenebilirlik, alarm]
---

# Gözlemlenebilirlik (Prometheus Metrics, OpenTelemetry ve Alarmlar)

hermEX, her daemon için yerel **Prometheus `/metrics`** exposition, **W3C Trace Context** destekli **OpenTelemetry (OTLP/HTTP)** distributed tracing ve veritabanı destekli **eşik tabanlı alarm kuralları** sunar. Tüm ayarlar MariaDB üzerinde (`observability_settings`, `alert_targets`, `alert_rules`, `alert_events`) saklanır ve daemon süreçleri yeniden başlatılmadan otomatik olarak güncellenir.

---

## Mimari ve Toplama Modları

| Yüzey | Yol ve Dinleme Adresi | Kimlik Doğrulama | Kapsam |
|---|---|---|---|
| **Daemon `/metrics`** | Yalın sunucu `127.0.0.1:8701..8714/metrics`<br/>Docker dahili `:8090/metrics` | Yok (yalnızca loopback / dahili pod ağı) | Go/runtime collector verileri + daemon `hermex_*` counter ve histogram metrikleri |
| **Birleşik `/admin/metrics`** | Admin Panel `GET /admin/metrics` | Bearer token (`hxm_...`), HTTP Basic Auth veya session cookie (`SystemAdmin` / `SystemAdminRO`) | Kümedeki tüm daemon'ları (yerel ve uzak pod'lar) tek çıktıya birleştirir ve küme seviyesi gauge metriklerini ekler |
| **OpenTelemetry Tracing** | `OTLP/HTTP` (`POST .../v1/traces`, HTTP/HTTPS protobuf) | Şifreli özel header desteği + SSRF koruması | Her daemon tracer provider başlatır; `gateway` ve dahili çağrılarda `traceparent` / `tracestate` taşır ve loglara `trace_id` yazar |
| **Alarm Değerlendirme ve Hedefler** | `hermex-admin serve` arka plan döngüsü (advisory lock) + CLI/MCP/UI | HMAC-SHA256 imzalı webhook + SSRF koruması | 9 farklı küme metriğini ölçer; `firing`, `resolved` ve `test` bildirimlerini gönderir |

### Daemon Loopback Port Haritası (Yalın Kurulum)

| Daemon | Loopback `/healthz` ve `/metrics` Portu |
|---|---|
| `mta` / `imap` / `pop3` | `8701` / `8702` / `8703` |
| `webmail` / `dav` / `activesync` | `8704` / `8705` / `8706` |
| `ews` / `mapi` / `notify` | `8707` / `8708` / `8709` |
| `gateway` / `admin` / `fetchmail` | `8710` / `8711` / `8712` |
| `sieve` / `jmap` | `8713` / `8714` |

---

## Prometheus Yapılandırması

### 1. Metrics Bearer Token Oluşturma

Admin Panel üzerinde **Sistem -> Gözlemlenebilirlik ve Alarmlar** sayfasından veya CLI üzerinden `/admin/metrics` endpoint'ini etkinleştirip bir bearer token oluşturun:

```bash
hermex-admin --config /etc/hermex/config.json set-observability-settings --metrics-enabled=on
hermex-admin --config /etc/hermex/config.json rotate-metrics-token
```

Yalnızca tek sefer gösterilen `hxm_...` token değerini Prometheus sunucusunda `/etc/prometheus/hermex_metrics_token` dosyasına kaydedin.

### 2. Örnek `prometheus.yml` Scrape Yapılandırması

`/admin/metrics` endpoint'i üzerinden tek bir HTTPS scrape job'ı ile tüm 14 servis ve küme gauge metrikleri toplanır:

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

Yalıtılmış bir dahili Docker Compose veya özel ağ içinde her konteynerin `:8090/metrics` adresini doğrudan scrape etmek de mümkündür.

### Temel `hermex_*` Metrik Listesi

| Metrik Adı | Tür | Label'lar | Açıklama |
|---|---|---|---|
| `hermex_build_info` | Gauge | `service`, `version`, `commit` | Çalışan servis sürüm ve commit bilgisi |
| `hermex_daemon_up` | Gauge | `service`, `node_id`, `status` | Daemon sağlık durumu (`1` = Up, `0` = Degraded/Down) |
| `hermex_daemon_health_latency_seconds` | Gauge | `service`, `node_id` | `/healthz` yanıt gecikme süresi (saniye) |
| `hermex_http_requests_total` | Counter | `subsystem`, `method`, `status_class`, `service`, `node_id` | Durum sınıfına göre HTTP istek sayısı (`2xx`, `4xx`, `5xx`) |
| `hermex_http_request_duration_seconds` | Histogram | `subsystem`, `method`, `service`, `node_id` | HTTP gecikme dağılımı (`5ms` - `10s`) |
| `hermex_http_requests_in_flight` | Gauge | `subsystem`, `service`, `node_id` | Eşzamanlı işlenen HTTP istekleri |
| `hermex_http_rate_limited_total` | Counter | `subsystem`, `service`, `node_id` | Rate limiter tarafından HTTP `429` ile reddedilen istekler |
| `hermex_gateway_upstream_errors_total` | Counter | `route`, `service`, `node_id` | Gateway reverse-proxy arka uç hataları |
| `hermex_tcp_connections_active` | Gauge | `protocol`, `service`, `node_id` | Etkin istemci TCP oturumları (`smtp`, `imap`, `pop3`, `sieve`) |
| `hermex_tcp_connections_total` | Counter | `protocol`, `outcome`, `service`, `node_id` | Toplam TCP bağlantıları ve sonuçları |
| `hermex_auth_failures_total` | Counter | `subsystem`, `service`, `node_id` | Kimlik doğrulama hataları |
| `hermex_auth_lockouts_total` | Counter | `subsystem`, `service`, `node_id` | Tetiklenen brute-force kilitlenmeleri |
| `hermex_smtp_messages_total` | Counter | `result`, `service`, `node_id` | SMTP gelen ve submission işlem sonuçları |
| `hermex_mta_deliveries_total` | Counter | `result`, `service`, `node_id` | Yerel posta kutusu teslimat sonuçları |
| `hermex_relay_deliveries_total` | Counter | `result`, `service`, `node_id` | Giden SMTP relay teslimat sonuçları |
| `hermex_antispam_verdicts_total` | Counter | `verdict`, `spf`, `dkim`, `dmarc`, `service`, `node_id` | SPF/DKIM/DMARC sonucu ile antispam kararları |
| `hermex_av_scans_total` | Counter | `result`, `service`, `node_id` | ClamAV virüs tarama sonuçları |
| `hermex_mailbox_failures_total` | Counter | `service`, `node_id` | Teslimat sırasında bozuk posta kutusu hataları |
| `hermex_log_dropped_total` | Counter | `kind`, `service`, `node_id` | Merkezi log düşüşü veya yerel disk spill sayısı |
| `hermex_relay_queue_messages` | Gauge | `state` | Kuyruk durumuna göre bekleyen ileti sayısı (`pending`, `deferred`, `interrupted`, `held`, `total`) |
| `hermex_relay_queue_oldest_seconds` | Gauge | `node_id` | Kuyruktaki en eski iletinin saniye cinsinden yaşı |
| `hermex_tls_cert_expiry_seconds` | Gauge | `name` | Kayıtlı TLS sertifikalarının bitişine kalan süre (saniye) |
| `hermex_alert_rules_total` | Gauge | `enabled` | Etkin ve devre dışı alarm kurallarının sayısı |
| `hermex_alerts_firing` | Gauge | `scope` | Şu anda tetiklenmiş alarm kuralı sayısı |
| `hermex_mailbox_failures_recent` | Gauge | `window` | Son `24h` içindeki kalıcı posta kutusu teslimat hataları |
| `hermex_domain_mail_total` | Counter | `domain`, `direction`, `result`, `service`, `node_id` | İsteğe bağlı alan adı etiketli posta akış metriği (`metrics_domain_labels=true` ile etkinleşir) |

### Örnek Grafana PromQL Sorguları

```promql
# Kümede yanıt vermeyen veya degraded daemon'lar
hermex_daemon_up == 0

# Alt sistem bazında 5 dakikalık HTTP 5xx hata oranı
sum by (subsystem) (rate(hermex_http_requests_total{status_class="5xx"}[5m]))
  /
clamp_min(sum by (subsystem) (rate(hermex_http_requests_total[5m])), 1)

# Alt sistemlere göre p95 HTTP yanıt gecikmesi
histogram_quantile(0.95, sum by (le, subsystem) (rate(hermex_http_request_duration_seconds_bucket[5m])))

# Kuyrukta bekleyen (deferred / held / pending) iletiler
sum by (state) (hermex_relay_queue_messages{state=~"deferred|held|pending"})

# En yakın TLS sertifikası bitiş süresi (gün)
min(hermex_tls_cert_expiry_seconds) / 86400
```

---

## OpenTelemetry Distributed Tracing (OTLP/HTTP)

### 1. Örnek OpenTelemetry Collector Yapılandırması

Jaeger veya Grafana Tempo arkasına yerleşen bir collector için örnek `otlphttp` alıcı yapılandırması:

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

### 2. hermEX Üzerinde OTLP Aktarımını Etkinleştirme

Tüm hermEX HTTP servisleri gelen W3C `traceparent` / `tracestate` başlıklarını işler, `gateway` reverse-proxy ve dahili pod çağrıları üzerinden aktarır ve merkezi log kayıtlarına `trace_id` alanı ekler.

Genel ağ üzerindeki collector endpoint adresleri için HTTPS kullanın; yalnızca güvenilir özel ağ veya loopback içi bağlantılarda `--otel-allow-internal=on` ve `--otel-insecure=on` bayraklarını etkinleştirin:

```bash
hermex-admin --config /etc/hermex/config.json set-observability-settings \
  --otel-enabled=on \
  --otel-endpoint=https://otel-collector.example.com/v1/traces \
  --otel-service-prefix=hermex-prod \
  --otel-sample-rate=0.25 \
  --otel-headers='Authorization: Bearer otel-ingest-token'
```

Bağlantıyı Admin UI (**Test span gönder**), CLI veya MCP (`test_otlp`) ya da API (`POST /admin/observability/otel/test`) ile doğrulayabilirsiniz.

---

## Eşik Tabanlı Alarm Kuralları ve Webhook Bildirimleri

### Desteklenen Alarm Metrikleri

| Metrik Anahtarı | Ölçüm Kaynağı | Örnek Eşik Koşulu |
|---|---|---|
| `daemon_down` | Küme `/healthz` kontrolleri (`Down` veya `Degraded` daemon sayısı) | `gt 0` (critical) |
| `mailq_total` | MariaDB giden relay kuyruğundaki toplam ileti | `gt 500` (warning) |
| `mailq_held` | Müdahale bekleyen `held` durumundaki ileti sayısı | `gt 0` (warning) |
| `mailq_oldest_seconds` | Kuyruktaki en eski iletinin yaşı (saniye) | `gt 1800` (critical) |
| `tls_cert_expiry_days` | Kayıtlı TLS sertifikalarından en az kalan gün sayısı (sertifika yoksa `9999`) | `lt 14` (warning) |
| `auth_lockouts_recent` | Pencere içindeki `auth.throttled` ve `auth.lockout` log kayıtları | `gt 20` (warning) |
| `log_spill_active` | Log veritabanına ulaşılamadığında disk spill göstergeleri | `gt 0` (critical) |
| `mailbox_failures_recent` | Son penceredeki `delivery.mailbox_unusable` kayıtları | `gt 0` (critical) |
| `av_errors_recent` | Son penceredeki `av.scanner.unavailable` ve `av.scanner.error` kayıtları | `gt 5` (warning) |

### Desteklenen Bildirim Hedefleri

| Tür (`kind`) | Parametreler | Açıklama |
|---|---|---|
| `webhook` | `url`, isteğe bağlı `secret`, özel header'lar, `allow_internal` | JSON gövde; `X-Hermex-Timestamp` ve `X-Hermex-Signature-256` (`sha256=HMAC_SHA256(secret, "<unix_ts>." + raw_body)`) ile imzalanır |
| `alertmanager` | Prometheus Alertmanager `/api/v2/alerts` URL'i | Standart Alertmanager v2 JSON dizisi gönderir |
| `slack` | Incoming webhook URL'i | Özet bilgisi içeren Slack ek kartı |
| `discord` | Discord webhook URL'i | Renk kodlu embed kartı |
| `email` | Alıcı adresi (`email_to`) | Yerleşik MTA/relay üzerinden e-posta gönderir |

### Örnek: CLI ile Hedef ve Kural Oluşturma

```bash
# 1. HMAC imzalı webhook hedefi ekle
hermex-admin --config /etc/hermex/config.json create-alert-target \
  --name=OpsWebhook \
  --kind=webhook \
  --url=https://hooks.example.com/hermex-alerts \
  --secret=guclu-hmac-gizli-anahtar

# 2. Hedefe test bildirimi gönder
hermex-admin --config /etc/hermex/config.json test-alert-target 1

# 3. Eşik kurallarını tanımla (--targets boş bırakılırsa tüm etkin hedeflere gönderilir)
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

# 4. Manuel değerlendirme çalıştır ve alarm geçmişini incele
hermex-admin --config /etc/hermex/config.json evaluate-alerts
hermex-admin --config /etc/hermex/config.json list-alert-events --limit=20
```

### Webhook İmzası Doğrulama (`webhook` hedefleri)

Her `webhook` isteği `X-Hermex-Event` (`alert.firing`, `alert.resolved` veya `alert.test`), `X-Hermex-Timestamp` ve `X-Hermex-Signature-256` (`sha256=<hex>`) başlıklarını taşır. Alıcı servisinizde imzayı şu şekilde doğrulayın:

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

## CLI ve MCP Araç Eşdeğerleri

Tüm gözlemlenebilirlik ve alarm işlemleri Admin Web UI, REST API (`/admin/observability/*`, `/admin/alerts/*`, `/admin/metrics`), CLI (`hermex-admin`) ve MCP (`/admin/mcp`, `SystemAdmin` yazma veya okuma token'ı gerektirir) yüzeylerinde birebir eşdeğer olarak sunulur:

| İşlem | CLI Alt Komutu | MCP Aracı (`Scope`) |
|---|---|---|
| Gözlemlenebilirlik ayarlarını görüntüle | `show-observability-settings` | `show_observability_settings` (`read`) |
| Metrics / OTLP ayarlarını güncelle | `set-observability-settings` | `set_observability_settings` (`read_write`) |
| `/admin/metrics` token yenile | `rotate-metrics-token` | `rotate_metrics_token` (`read_write`) |
| `/admin/metrics` token iptal et | `revoke-metrics-token` | `revoke_metrics_token` (`read_write`) |
| OTLP test span gönder | Admin UI / API `POST /otel/test` | `test_otlp` (`read_write`) |
| Alarm hedeflerini listele | `list-alert-targets` | `list_alert_targets` (`read`) |
| Hedef ekle / güncelle / sil | `create-alert-target`, `update-alert-target`, `delete-alert-target` | `create_alert_target`, `update_alert_target`, `delete_alert_target` (`read_write`) |
| Hedefe test bildirimi gönder | `test-alert-target <id>` | `test_alert_target` (`read_write`) |
| Alarm kurallarını listele | `list-alert-rules` | `list_alert_rules` (`read`) |
| Kural ekle / güncelle / sil | `create-alert-rule`, `update-alert-rule`, `delete-alert-rule` | `create_alert_rule`, `update_alert_rule`, `delete_alert_rule` (`read_write`) |
| Kuralları hemen değerlendir | `evaluate-alerts` | `evaluate_alerts` (`read_write`) |
| Alarm geçmişini listele | `list-alert-events` | `list_alert_events` (`read`) |
