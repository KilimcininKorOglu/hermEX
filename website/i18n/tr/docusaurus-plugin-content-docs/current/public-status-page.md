---
title: Herkese Açık Durum Sayfası ve Planlı Bakım Duyuruları
description: Müşteriler ve son kullanıcılar için kimlik doğrulama gerektirmeyen /status sayfasını, bileşen sağlık durumlarını, olay geçmişini ve Webmail duyuru bandını yayınlayın.
---

# Herkese Açık Durum Sayfası ve Planlı Bakım Duyuruları

Herkese açık durum sayfası, müşteriler ve son kullanıcılar için arındırılmış hizmet sağlık bilgisini `/status` (hem gateway üzerinden mail host'unda hem yönetim paneli host'unda) ve `/status/json` adreslerinde sunar. Kimlik doğrulama gerekmez.

## Önbelleklenmiş Sağlık Örneklemesi

Ziyaretçiler hiçbir zaman canlı daemon health probe tetiklemez. `LockStatusPage` ile korunan arka plan worker'ı `refresh_seconds` (varsayılan 60 saniye) aralığında mevcut `health_targets` hedeflerini (`podbridge` ile uzak pod'lar dahil) yoklar ve arındırılmış durumları `status_components` tablosuna yazar:

- `SMTP` (`mta`)
- `IMAP` (`imap`)
- `POP3` (`pop3`)
- `Webmail` (`webmail`, `webmail2`)
- `EAS / EWS` (`activesync`, `ews`)
- `CalDAV / CardDAV` (`dav`)
- `JMAP` (`jmap`)
- `MAPI / HTTP` (`mapi`)
- `ManageSieve` (`sieve`)

İç URL'ler, sürüm bilgileri, sunucu adları, ham hata mesajları ve yönetici kimlikleri `/status`, `/status/json` veya `/api/v1/status/banner` yanıtlarında kesinlikle yer almaz.

## Olaylar, Planlı Bakım ve Webmail Duyuru Bandı

Yöneticiler olayları (`investigating`, `identified`, `monitoring`, `resolved`) ve planlı bakım pencerelerini (`scheduled`, `in_progress`, `completed`) Yönetim Paneli (`/admin/ui/status-page`), REST API, CLI veya MCP üzerinden yönetir:

- Aktif olaylar ve `in_progress` durumundaki bakım pencereleri ilgili bileşenin durumunu otomatik ezer (en yüksek önem derecesi geçerlidir).
- `auto_incident_enabled` açıldığında (varsayılan `false`), ardışık kesinti sayısı `auto_incident_threshold` (varsayılan `3`) değerine ulaştığında otomatik olay açılır ve bileşen `operational` durumuna döndüğünde otomatik kapatılır.
- Webmail `GET /api/v1/status/banner` adresini sorgular ve aktif bir olay veya bakım duyurusu varsa `/status` bağlantısı içeren kapatılabilir bir üst bant gösterir.

## Ayarlar

Ayarlar `status_page_settings` tablosunda saklanır:

| Alan                      | Varsayılan       | Açıklama                                                                                            |
|---------------------------|------------------|-----------------------------------------------------------------------------------------------------|
| `enabled`                 | `true`           | `/status`, `/status/json` ve Webmail duyuru bandını yayınlar. Kapatıldığında `/status` `404` döner. |
| `title`                   | `Service Status` | Sayfada görüntülenen ana başlık.                                                                    |
| `description`             | Varsayılan özet  | Başlık altındaki açıklama.                                                                          |
| `refresh_seconds`         | `60`             | Arka plan örnekleme ve tarayıcı yenileme aralığı (15 ile 3600 saniye).                              |
| `auto_incident_enabled`   | `false`          | Ardışık kesintilerde otomatik olay açma ve kapatmayı etkinleştirir.                                 |
| `auto_incident_threshold` | `3`              | Otomatik olay için gereken ardışık kesinti sayısı (1 ile 20).                                       |
| `incident_history_days`   | `30`             | Çözülen olay ve tamamlanan bakım kayıtlarını saklama süresi (1 ile 365 gün).                        |

## Yönetim Paneli, REST API, CLI ve MCP

- **Yönetim Paneli**: `/admin/ui/status-page`
- **Genel adresler**: `GET /status`, `GET /status/json`, `GET /api/v1/status/banner`
- **Yönetici REST API**:
  - `GET / PUT /admin/status-page/settings`
  - `GET /admin/status-page/snapshot`
  - `POST /admin/status-page/refresh`
  - `GET / POST /admin/status-page/incidents`
  - `GET / PUT / DELETE /admin/status-page/incidents/{id}`
  - `POST /admin/status-page/incidents/{id}/updates`
- **CLI (`hermex-admin`)**: `status-page-settings`, `set-status-page-settings`, `show-public-status`, `refresh-public-status`, `list-status-incidents`, `show-status-incident`, `create-status-incident`, `update-status-incident`, `add-status-incident-update`, `delete-status-incident`.
- **MCP araçları**: `show_status_page_settings`, `set_status_page_settings`, `show_public_status`, `refresh_public_status`, `list_status_incidents`, `show_status_incident`, `create_status_incident`, `update_status_incident`, `add_status_incident_update`, `delete_status_incident`.
