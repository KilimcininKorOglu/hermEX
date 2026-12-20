---
title: Mobil Push Köprüsü (APNs / FCM / UnifiedPush)
---

# Mobil Push Köprüsü (APNs / FCM / UnifiedPush)

hermEX, iOS, Android ve UnifiedPush istemcilerinin pil tüketen uzun ömürlü IMAP IDLE veya ActiveSync Ping bağlantıları tutmadan yeni ileti bildirimi alabilmesi için yerleşik bir mobil push uyandırma köprüsü sunar.

## Desteklenen Sağlayıcılar ve İstemci Yüzeyleri

| Sağlayıcı   | Kimlik Doğrulama / Protokol                                          | Kayıt Yüzeyi                                |
|-------------|----------------------------------------------------------------------|---------------------------------------------|
| APNs        | HTTP/2 JWT (`.p8` ES256) veya mTLS istemci sertifikası               | IMAP `XAPPLEPUSHSERVICE`, Webmail API, REST |
| FCM HTTP v1 | OAuth2 Service Account (RS256 JWT takası, önbellekli)                | Webmail API, REST                           |
| UnifiedPush | RFC 8030 HTTP POST, opsiyonel RFC 8291 `aes128gcm` ve RFC 8292 VAPID | Webmail API, Webmail Ayarlar, REST          |

## Gizlilik Modları

- **`wakeup` (varsayılan):** Sıfır PII. Gönderen ve konu kuyruğa yazılmaz ve dış push servislerine iletilmez. Apple Mail `XAPPLEPUSHSERVICE` cihazları her zaman sessiz `{"aps":{"account-id":"..."}}` bildirimi alır.
- **`preview`:** Global veya domain bazında yöneticinin açabileceği opsiyonel gönderen ve konu önizlemesi. Kullanıcı cihaz bazında `payload_mode_override: "wakeup"` ile sessiz moda zorlayabilir.

## Kuyruk, Birleştirme ve Ölü Token Yönetimi

- Gelen Inbox teslimatları (`mta` ve IMAP `APPEND`), `mobile_push_deliveries` kuyruğuna eklenir.
- `coalesce_seconds` (varsayılan `5sn`) içinde aynı `(device_id, mailbox)` için gelen çoklu iletiler tek uyandırma olarak birleştirilir (`coalesced_count` ve `unread_count` güncellenir).
- `hermex-notify` içindeki cluster-kilitli worker, bekleyen bildirimleri üstel backoff (`15s`, `60s`, `5m`, `15m`, `60m`) ve `Retry-After` desteğiyle gönderir.
- APNs `410`/`BadDeviceToken`/`Unregistered`/`DeviceTokenNotForTopic`, FCM `404`/`UNREGISTERED` ve UnifiedPush `404`/`410` yanıtları cihazı otomatik olarak `status='invalid'`, `active=0` işaretler.

## Güvenlik Kontrolleri

- APNs `.p8`, mTLS private key ve FCM service account JSON verileri `key_secret` (AES-GCM) ile şifreli saklanır ve API, UI, CLI veya MCP çıktısında ham haliyle döndürülmez.
- UnifiedPush `endpoint` adresleri `ssrfguard` koruması ile `unifiedpush_allowed_hosts` / `unifiedpush_blocked_hosts` kurallarından geçer.
- Webmail API `endpoint`'leri HttpOnly session cookie veya OAuth2 Bearer token kabul eder ve yalnızca cihaz sahibinin silme/test yapmasına izin verir.

## Yönetim Araçları

- **Admin Panel:** **Cihazlar ve Politika -> Mobil push köprüsü** (`/admin/ui/mobile-push`) ve `/admin/mobile-push/*` REST `endpoint`'leri.
- **Webmail Ayarlar:** **Ayarlar -> Mobil Push Cihazları** (`/api/v1/mobile-push/*`).
- **CLI:** `show-mobile-push-config`, `set-mobile-push-config`, `delete-mobile-push-config`, `list-mobile-push-devices`, `delete-mobile-push-device`, `test-mobile-push-device`, `list-mobile-push-deliveries`, `dispatch-mobile-push`, `prune-dead-mobile-push-devices`, `mobile-push-summary`.
- **MCP:** `/admin/mcp` üzerinden aynı 10 araç.
- **Prometheus Metrikleri:** `hermex_mobile_push_deliveries_total`, `hermex_mobile_push_dead_tokens_total`, `hermex_mobile_push_active_devices`, `hermex_mobile_push_queue_pending`.
