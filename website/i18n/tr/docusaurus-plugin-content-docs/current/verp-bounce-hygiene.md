---
title: VERP Bounce Yönetimi
---

# VERP Bounce Yönetimi

hermEX, dağıtım listeleri (`mlist`) ve toplu gönderimler (`mail_merge`) için kısa, domain'e bağlı ve HMAC-SHA256 imzalı VERP dönüş adresleri ile alıcı bazlı bounce takibi yapar.

## Zarf Biçimi ve Backscatter Koruması

Giden liste ve toplu gönderim iletilerinde aşağıdaki dönüş adresi biçimi kullanılır:

```text
vrp=<envelope-id>=<unix-ts-base36>=<mac16hex>@<domain>
```

- Alıcı adresinin uzunluğundan bağımsız olarak RFC 5321 64-byte local-part sınırına sığar.
- SMTP zarfında alıcının e-posta adresini açık etmez.
- Gelen SMTP bounce kabulünde yalnızca null sender (`MAIL FROM:<>`) kabul edilir; diğer gönderenler `550 5.7.1` ile reddedilir.
- Sabit zamanlı HMAC-SHA256 imzası, domain eşleşmesi, zarf kaydı ve geçerlilik süresi (`token_ttl_days`, varsayılan `14`) doğrulanır.
- RFC 3464 (`message/delivery-status`) içindeki kalıcı `5xx` hard bounce olayları geçici `4xx` gecikmelerinden ve yapılandırılmamış yanıtlardan ayrılır.

## Otomatik Temizlik Aksiyonları

Ayarlar MariaDB (`verp_bounce_settings`) üzerinde tutulur ve `mta`, gönderim daemon'ları ile `webmail` genelinde restart gerektirmeden uygulanır:

| Ayar                    | Varsayılan | Açıklama                                                                                                  |
|-------------------------|------------|-----------------------------------------------------------------------------------------------------------|
| `enabled`               | `true`     | VERP zarf üretimini ve `ExpandMList` susturma filtresini açar                                             |
| `hard_bounce_threshold` | `3`        | `window_days` içinde gereken kalıcı `5xx` hata sayısı                                                     |
| `window_days`           | `30`       | Hard bounce sayımı için kayan pencere (gün)                                                               |
| `token_ttl_days`        | `14`       | İmzalı VERP dönüş adreslerinin geçerlilik süresi                                                          |
| `default_action`        | `mute`     | `mute` (`ExpandMList` içinde atla), `remove` (normal listeden çıkar) veya `report_only`                   |
| `notify_list_owner`     | `true`     | Eşik aşıldığında liste sahibine veya toplu gönderim sahibine tek seferlik null-sender özet maili gönderir |
| `suppress_mail_merge`   | `true`     | Mail merge kuyruğuna almadan önce susturulmuş alıcıları atlar                                             |
| `event_retention_days`  | `90`       | `verp_bounce_events` kayıtlarının temizlik öncesi saklama süresi                                          |

Susturulan liste üyeleri `BrowseMListMembers` görünümünde kalır ve yöneticiler tarafından tek tıkla geri açılabilir.

## Yönetim

- **Web UI**: `/admin/ui/verp-bounce`
- **REST API**: `GET/PUT /admin/verp-bounce/settings`, `GET /admin/verp-bounce/events`, `GET /admin/verp-bounce/members`, `POST /admin/verp-bounce/members/mute`, `POST /admin/verp-bounce/members/reset`, `POST /admin/verp-bounce/prune`
- **CLI**: `show-verp-settings`, `set-verp-settings`, `list-verp-events`, `list-verp-members`, `mute-verp-member`, `reset-verp-member`, `prune-verp`
- **MCP**: `show_verp_settings`, `set_verp_settings`, `list_verp_events`, `list_verp_members`, `mute_verp_member`, `reset_verp_member`, `prune_verp`
