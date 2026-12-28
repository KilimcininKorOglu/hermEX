---
id: team-ooo-board
title: Ekip İzin / Tatil Takvimi ve İzin Onayları
sidebar_label: Ekip OOF Panosu
sidebar_position: 39
description: Onaylı izinleri, posta kutusu OOF pencerelerini ve takvim OOF etkinliklerini tek yatay zaman çizelgesinde görüntüleyin ve yönetici onaylarını yönetin.
keywords: [hermEX Ekip OOF, izin onayı, tatil takvimi, yatay zaman çizelgesi]
---

# Ekip İzin / Tatil Takvimi ve İzin Onayları

Ekip OOF Panosu; onaylı izin taleplerini, aktif posta kutusu OOF pencerelerini ve takvimdeki `Out of Office` / `Working Elsewhere` etkinliklerini tek bir yatay zaman çizelgesinde birleştirir.

## Desteklenen Ekip Kaynakları

Kullanıcılar organizasyon kapsamlı üç kaynak arasında geçiş yapabilir:

- **Departmanlar:** Dizin departman özniteliği (`PR_DEPARTMENT_NAME`) ve Hierarchical Address Book (HAB) gruplarından üretilir.
- **Dağıtım Listeleri:** Kullanıcının domain veya organizasyon kapsamında görebildiği dağıtım listeleri.
- **Çalışma Alanları:** Kullanıcının üyesi olduğu aktif `TeamWorkspace` kayıtları.

Her üye sorgusu organizasyon ve Address Book Policy erişim kontrolünden geçer.

## İzin Onay Akışı ve Gizlilik

- Kullanıcılar kapsayıcı `YYYY-MM-DD` başlangıç ve bitiş tarihleri ile `vacation`, `sick`, `personal`, `remote` veya `holiday` türünde izin talebi oluşturur.
- `require_manager_approval` açıkken atanan yönetici (`GetUserHierarchy`) veya domain/sistem yöneticisi talebi onaylar ya da reddeder. Kendi talebini onaylama reddedilir (`403 Forbidden`).
- Onay verildiğinde `auto_create_calendar_event` açık ise kullanıcının takvimine tam gün `BusyOOF` (`remote` için `BusyWorkingElsewhere`) etkinliği yazılır. Böylece Webmail, IMAP, CalDAV, ActiveSync, EWS, MAPI, JMAP ve Free/Busy aynı durumu gösterir.
- `auto_enable_oof` açık ise ve aktif bir OOF penceresi yoksa `remote` dışındaki izinlerde posta kutusu otomatik yanıt penceresi açılır.
- Onaylı bir talep iptal edildiğinde oluşturulan takvim etkinliği soft-delete ile kaldırılır.
- **Gizlilik:** Aynı organizasyon veya ABP içindeki ekip arkadaşları yalnız tarih bloklarını görür. Gerekçe, etkinlik konusu ve OOF yanıt metni yalnızca talep sahibine, atanan onaylayıcıya veya hedef takvimde `FrightsReadAny` iznine sahip kullanıcılara döndürülür. Bekleyen talepler diğer üyelere gizlidir.

## Webmail Endpoint'leri

| Yöntem | Yol                                     | Amaç                                                                                  |
|--------|-----------------------------------------|---------------------------------------------------------------------------------------|
| `GET`  | `/api/v1/team-ooo/settings`             | Geçerli ekip OOF politikasını döndürür                                                |
| `GET`  | `/api/v1/team-ooo/sources`              | Görünen departman, grup ve çalışma alanlarını listeler                                |
| `GET`  | `/api/v1/team-ooo/board`                | Yatay zaman çizelgesi satırlarını döndürür (`sourceType`, `sourceId`, `start`, `end`) |
| `GET`  | `/api/v1/team-ooo/requests`             | Kendi taleplerini (`scope=mine`) veya onay kuyruğunu (`scope=approvals`) listeler     |
| `POST` | `/api/v1/team-ooo/requests`             | Yeni izin talebi oluşturur                                                            |
| `POST` | `/api/v1/team-ooo/requests/{id}/decide` | Bekleyen talebi onaylar veya reddeder                                                 |
| `POST` | `/api/v1/team-ooo/requests/{id}/cancel` | Bekleyen veya onaylı talebi iptal eder                                                |

## Yönetim Paneli, CLI ve MCP Paritesi

Sistem yöneticileri genel politikayı **Yönetim Paneli -> Limitler ve Politikalar -> Ekip izin/tatil takvimi ve izin onayları** kartından yönetir. Bekleyen talepler panel, REST API, CLI ve MCP üzerinden onaylanabilir veya reddedilebilir.

### REST API

- `GET /admin/team-ooo-settings`
- `PUT /admin/team-ooo-settings`
- `GET /admin/leave-requests`
- `POST /admin/leave-requests/{id}/decide`

### CLI

```bash
hermex-admin -config /etc/hermex/config.json team-ooo-settings
hermex-admin -config /etc/hermex/config.json team-ooo-settings \
  --enabled=on \
  --require-approval=on \
  --auto-calendar=on \
  --auto-oof=off \
  --show-working-elsewhere=on \
  --max-window-days=92 \
  --max-members=50 \
  --max-leave-days=60
hermex-admin -config /etc/hermex/config.json leave-requests --status=pending
hermex-admin -config /etc/hermex/config.json leave-decide 42 --decision=approved --note="Onaylandı"
```

### MCP Araçları

- `show_team_ooo_settings`
- `set_team_ooo_settings`
- `list_leave_requests`
- `decide_leave_request`
- `show_system_settings` (`team_ooo_settings` alanını içerir)
