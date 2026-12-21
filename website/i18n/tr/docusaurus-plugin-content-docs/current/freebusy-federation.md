---
id: freebusy-federation
title: Kurumlar Arası Free/Busy Federasyonu
sidebar_label: Free/Busy Federasyonu
description: İmzalı JWT token'ları veya EWS SOAP ile kurumlar, uzak hermEX sunucuları ve Microsoft Exchange arasında güvenli takvim müsaitlik paylaşımı.
---

# Kurumlar Arası Free/Busy Federasyonu

Kurumlar Arası Free/Busy Federasyonu, organizasyonları birleştirmeden ve özel etkinlikleri açığa çıkarmadan güvenilir iş ortağı domain'leri arasında takvim müsaitlik bilgisi paylaşmanızı sağlar. Karşılıklı güven, kısa ömürlü imzalı token'lar, replay koruması, takvim ACL kontrolü ve fail-closed gizlilik kuralları EWS, Webmail, CalDAV ve ActiveSync üzerinde aynı motordan uygulanır.

## Desteklenen Hedef Türleri

| Hedef Türü     | Açıklama                                                                                  | Auth Modu                                        |
|----------------|-------------------------------------------------------------------------------------------|--------------------------------------------------|
| `local`        | Aynı hermEX kümesindeki farklı kurum domain'leri (karşılıklı giden + gelen güven gerekir) | `hmac` veya `ed25519`                            |
| `hermex`       | Uzak hermEX sunucusu (`/.well-known/hermex-federation` + `/ews/federation/freebusy`)      | `hmac` (HS256) veya `ed25519` (EdDSA JWT + JWKS) |
| `exchange_ews` | Harici Exchange sunucusu (`[MS-OXWAVLS]` SOAP `GetUserAvailability`)                      | `ews_bearer` veya `ews_basic`                    |

## Detay Düzeyleri ve Gizlilik

- `none`: Tüm kurumlar arası sorguları reddeder.
- `availability_only`: Yalnızca meşgul/belirsiz/OOF zaman aralıklarını ve çalışma saatlerini döndürür.
- `limited_details`: Hedef takvim ACL'i ayrıntılı okuma hakkı (`FrightsFreeBusyDetailed` veya `FrightsReadAny`) veriyorsa özel olmayan `Subject` ve `Location` alanlarını döndürür. Özel (`PrSensitivity >= 2`) etkinliklerin konusu ve konumu kurumlar arasında hiçbir zaman paylaşılmaz.

`local` güven ilişkilerinde geçerli düzey `min(outbound_detail, inbound_detail)` değeridir. Her iki domain'de de karşı tarafa yönelik etkin güven kaydı olmalıdır.

## Keşif ve Gelen Endpoint'ler

- `GET /.well-known/hermex-federation`: `enabled`, gelen endpoint yolu (`/ews/federation/freebusy`) ve açık Ed25519 JWK (`keys` / `jwks.keys`) bilgisini yayımlar. Özel anahtarlar `key_secret` ile şifrelenir.
- `POST /ews/federation/freebusy`: İlişkinin `auth_mode` değeriyle eşleşen algoritmayla imzalı Bearer JWT ister (`hmac` için `HS256`, `ed25519` için `EdDSA`). Süresi geçmiş, `iss`/`aud`/`sub`/`tgt` alanı uyuşmayan, tekrar kullanılan `jti` değerleri ve `max_window_days` sınırını aşan aralıklar reddedilir.

Tüm giden HTTP çağrıları `ssrfguard` üzerinden geçer. Genel `allow_internal` ayarı açılmadıkça düz HTTP ve dahili IP aralıkları reddedilir.

## Yönetim

### Admin Panel

**Dizin -> Free/Busy Federasyonu** (`/admin/ui/federation`) sayfasından genel ayarları yönetebilir, Ed25519 imza anahtarını yenileyebilir, ilişki ekleyip test edebilir, HMAC secret rotasyonu yapabilir (geçiş süresince `prev_shared_secret` geçerli kalır) ve son sorgu kayıtlarını inceleyebilirsiniz.

### CLI (`hermex-admin`)

```bash
hermex-admin show-federation-settings
hermex-admin set-federation-settings --enabled=true --token-ttl=120 --max-window-days=42
hermex-admin rotate-federation-key
hermex-admin create-federation-relationship "Partner" a.example b.example --target-type=local --auth-mode=hmac --outbound-detail=availability_only --inbound-detail=availability_only
hermex-admin list-federation-relationships
hermex-admin rotate-federation-secret 1
hermex-admin test-federation-relationship 1
hermex-admin list-federation-logs --limit=50
```

### MCP Araçları

- `show_federation_settings`, `set_federation_settings`, `rotate_federation_key`
- `list_federation_relationships`, `create_federation_relationship`, `update_federation_relationship`, `delete_federation_relationship`
- `rotate_federation_secret`, `test_federation_relationship`, `list_federation_logs`

## Protokol Entegrasyonu

- **EWS**: Alıcı bulunamadığında veya `MayReach` dışında kaldığında `GetUserAvailability` ve `GetMeetingSuggestions` federasyona düşer.
- **Webmail**: `/api/v1/calendar/freebusy` yanıtında `federated: true` döner; Zamanlama Asistanı **Federe** rozeti gösterir. `/api/v1/calendar/find-meeting-time` federe aralıkları puanlamaya dahil eder.
- **CalDAV**: RFC 6638 outbox `VFREEBUSY` sorguları federe katılımcılar için `FREEBUSY;FBTYPE=...` satırları üretir.
- **ActiveSync**: `Options>Availability` içeren `ResolveRecipients` istekleri kurumlar arası adresleri çözüp `MergedFreeBusy` dizisi döndürür.
