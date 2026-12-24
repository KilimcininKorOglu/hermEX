---
title: SMTP FUTURERELEASE, DELIVERBY ve LIMITS
---

# SMTP FUTURERELEASE, DELIVERBY ve LIMITS

hermEX; `internal/smtp`, `internal/relay` ve `internal/mta` katmanlarında MariaDB (`relay_settings`) üzerinden canlı okunan üç ESMTP uzantısını destekler.

## FUTURERELEASE (RFC 4865)

- Yalnızca submission portunda (`587`) duyurulur; gelen MX portunda (`25`) duyurulmaz ve `HOLDFOR`/`HOLDUNTIL` reddedilir.
- EHLO biçimi: `250-FUTURERELEASE <max-saniye> <max-utc-rfc3339>`.
- `MAIL FROM`, `HOLDFOR=<1..max>` (baştaki sıfır yok) veya `HOLDUNTIL=<Z ile biten UTC RFC3339>` kabul eder. Çift parametre, aralık dışı değer ve `release_at > deliver_by_at` durumu (RFC 4865 §5.2.2) `501 5.5.4` ile reddedilir.
- Hem yerel hem harici alıcılar `next_attempt = release_at` olarak tek dayanıklı relay kuyruğunda bekletilir; yerel alıcılar süre dolunca `DeliverLocal` ile teslim edilir.
- Kullanıcı ve sistem kotaları aşıldığında sırasıyla `552 5.7.16` ve `552 5.7.17` döner.
- DSN mesajları `Arrival-Date` ve `Future-Release-Request: for;<n>` veya `until;<utc>` alanını içerir.

## DELIVERBY (RFC 2852)

- EHLO biçimi: `250-DELIVERBY <min-saniye>`.
- `MAIL FROM`, `BY=<süre>;<N|R>[T]` kabul eder:
  - `R` modunda `<= 0` için `501 5.5.4`, `0 < süre < min` için `555 5.5.4` döner.
  - `N` modunda sıfır ve negatif süreler kabul edilir.
  - İsteğe bağlı `T`, `NOTIFY=NEVER` değilse aktarımda `"relayed"` DSN ister.
- Kuyruk süresi dolumu:
  - `R` modunda denemeler durdurulur; `5.4.7` durumlu ve `Deliver-by-date` alanlı başarısız DSN üretilir.
  - `N` modunda tek seferlik `4.4.7` durumlu gecikme DSN üretilir ve yeniden denemeler sürer.
- Giden relay aktarımı:
  - Uzak MTA `DELIVERBY` destekliyorsa kalan süre `BY=<kalan>;<mod>[T]` olarak iletilir.
  - `R` modu, `DELIVERBY` desteklemeyen veya `min-by-time > kalan` olan MX'leri reddeder.
  - `N` modu, `DELIVERBY` desteklemeyen MTA'lara aktarırken destek varsa `NOTIFY` içine `DELAY` ekler ve `"relayed"` DSN üretir.

## LIMITS (RFC 9422)

- EHLO biçimi: `250-LIMITS RCPTMAX=<n> MAILMAX=<n> RCPTDOMAINMAX=<n>` (her değer `1..999999`).
- `MAILMAX` oturumdaki tüm `MAIL FROM` komutlarını (başarılı ve başarısız) sayar; aşımda `452 4.5.3` döner.
- `RCPTMAX` işlemdeki tüm `RCPT TO` komutlarını (başarılı ve başarısız) sayar; aşımda `452 4.5.3` döner.
- `RCPTDOMAINMAX` oturumdaki farklı alıcı domain sayısını sınırlar; aşımda `452 4.5.3` döner.

## Varsayılan Ayarlar (`relay_settings`)

| Ayar                          | Varsayılan | CLI Flag (`set-relay-settings`)     |
|-------------------------------|------------|-------------------------------------|
| `future_release_enabled`      | `true`     | `--future-release=on|off`           |
| `future_release_max_seconds`  | `604800`   | `--future-release-max=<saniye>`     |
| `future_release_user_quota`   | `50`       | `--future-release-user-quota=<n>`   |
| `future_release_system_quota` | `1000`     | `--future-release-system-quota=<n>` |
| `deliverby_enabled`           | `true`     | `--deliverby=on|off`                |
| `deliverby_min_seconds`       | `60`       | `--deliverby-min=<saniye>`          |
| `smtp_mail_max`               | `100`      | `--smtp-mail-max=<n>`               |
| `smtp_rcpt_max`               | `1000`     | `--smtp-rcpt-max=<n>`               |
| `smtp_rcpt_domain_max`        | `100`      | `--smtp-rcpt-domain-max=<n>`        |

## Yönetim ve Doğrulama

- **Yönetim Paneli**: **Antispam & Relay -> Relay** paneli (`/admin/ui/antispam`).
- **CLI**: Yukarıdaki flag'lerle `hermex-admin set-relay-settings`.
- **MCP**: `set_relay_settings` aracı tüm JSON alanlarını kabul eder.
- **Canlı E2E**: `scripts/e2e/smtp_extensions_test.py`.
