---
title: Mobile Push Bridge (APNs / FCM / UnifiedPush)
---

# Mobile Push Bridge (APNs / FCM / UnifiedPush)

hermEX provides a built-in mobile push wakeup bridge for iOS, Android, and UnifiedPush mail clients so devices do not rely on battery-draining persistent IMAP IDLE or ActiveSync Ping connections.

## Supported Providers and Client Surfaces

| Provider    | Auth / Protocol                                                      | Registration Surface                        |
|-------------|----------------------------------------------------------------------|---------------------------------------------|
| APNs        | HTTP/2 JWT (`.p8` ES256) or mTLS client certificate                  | IMAP `XAPPLEPUSHSERVICE`, Webmail API, REST |
| FCM HTTP v1 | OAuth2 Service Account (RS256 JWT exchange, cached)                  | Webmail API, REST                           |
| UnifiedPush | RFC 8030 HTTP POST, optional RFC 8291 `aes128gcm` and RFC 8292 VAPID | Webmail API, Webmail Settings UI, REST      |

## Privacy Modes

- **`wakeup` (default):** Zero PII. Sender and subject are never stored in the queue or sent to external push relays. Apple Mail `XAPPLEPUSHSERVICE` devices always receive silent `{"aps":{"account-id":"..."}}` notifications.
- **`preview`:** Optional per-global or per-domain override allowing sender and subject previews for non-`imap_xapple` devices. Users can keep silent wakeup per device via `payload_mode_override: "wakeup"`.

## Queueing, Coalescing, and Dead Tokens

- New Inbox deliveries (`mta` and IMAP `APPEND`) enqueue pending rows in `mobile_push_deliveries`.
- Multiple messages arriving for the same `(device_id, mailbox)` inside `coalesce_seconds` (default `5s`) coalesce into a single wakeup with an incremented `coalesced_count` and refreshed `unread_count`.
- The cluster-locked worker inside `hermex-notify` drains due notifications concurrently with exponential backoff (`15s`, `60s`, `5m`, `15m`, `60m`) honoring `Retry-After`.
- APNs `410`/`BadDeviceToken`/`Unregistered`/`DeviceTokenNotForTopic`, FCM `404`/`UNREGISTERED`, and UnifiedPush `404`/`410` automatically mark the device `status='invalid'`, `active=0`.

## Security Controls

- APNs `.p8` keys, mTLS private keys, and FCM service account JSON are encrypted at rest with `key_secret` (AES-GCM) and never returned in API, UI, CLI, or MCP output.
- UnifiedPush endpoints pass strict SSRF filtering (`ssrfguard`) plus optional domain/global `unifiedpush_allowed_hosts` and `unifiedpush_blocked_hosts` policies.
- Webmail endpoints accept either HttpOnly session cookies or OAuth2 Bearer tokens and enforce owner-only deletion and test access.

## Configuration and Management

- **Admin Panel:** Navigate to **Devices & Policy -> Mobile push bridge** (`/admin/ui/mobile-push`) or use `/admin/mobile-push/*` REST endpoints.
- **Webmail Settings:** Users manage registered devices under **Settings -> Mobile Push Devices** (`/api/v1/mobile-push/*`).
- **CLI:** `show-mobile-push-config`, `set-mobile-push-config`, `delete-mobile-push-config`, `list-mobile-push-devices`, `delete-mobile-push-device`, `test-mobile-push-device`, `list-mobile-push-deliveries`, `dispatch-mobile-push`, `prune-dead-mobile-push-devices`, `mobile-push-summary`.
- **MCP:** Matching `*_mobile_push_*` tools are exposed under `/admin/mcp`.
- **Prometheus Metrics:** `hermex_mobile_push_deliveries_total`, `hermex_mobile_push_dead_tokens_total`, `hermex_mobile_push_active_devices`, `hermex_mobile_push_queue_pending`.
