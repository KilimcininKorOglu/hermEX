---
id: team-workspaces
title: Ortak Çalışma Alanı Paketleri
sidebar_label: Çalışma Alanları
---

Ortak Çalışma Alanı Paketleri (Team Workspace Bundles), tek bir müşteri veya proje için paylaşılan posta kutusu, ortak takvim, ortak kişi defteri ve ortak görev listesini tek bir `<slug>@<domain>` kimliği altında yönetir.

## Roller ve Yetkiler

Her çalışma alanında üyeler üç rolden birini alır ve izinler Gelen Kutusu, Gönderilenler, Taslaklar, Silinen Öğeler, Takvim, Kişiler ve Görevler klasörlerine otomatik eşitlenir:

| Rol      | Klasör Hakları                           | Store Owner | Send-As                         | Send-On-Behalf / Delegate | Webmail Yönetimi |
|----------|------------------------------------------|-------------|---------------------------------|---------------------------|------------------|
| `owner`  | `RightsAll`                              | Evet        | Evet                            | Evet                      | Evet (etkinken)  |
| `member` | `RightsEditor \| FrightsCreateSubfolder` | Hayır       | İsteğe bağlı (`member_send_as`) | Evet                      | Hayır            |
| `viewer` | `RightsReviewer` (salt okunur)           | Hayır       | Hayır                           | Hayır                     | Hayır            |

Çalışma alanı arşivlendiğinde (`status=archived`) Store Owner, `Send-As`, `Send-On-Behalf`, delegate ve otomatik gönderilen kopya izinleri kaldırılır; mevcut tüm üyeler yedi klasörde salt okunur `RightsReviewer` yetkisine alınır.

## Gelen İleti Kopyalama (`copy_to_members`)

Varsayılan olarak gelen mailler yalnızca çalışma alanı posta kutusuna teslim edilir. `copy_to_members` açıldığında MTA (hem gelen SMTP hem yerel gönderim) iletiyi gönderenin kendisi ve kota aşan kutular hariç `copy_inbox=true` işaretli etkin üyelere tek sıçramalı kopya olarak da iletir.

## Yüzeyler ve Parite

| Yüzey          | Yol / Komutlar                                                                                                                                                                                                              |
|----------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Admin Panel    | Dizin -> **Çalışma alanları** (`/admin/ui/workspaces`, ayrıntı `/admin/ui/workspaces/{id}`)                                                                                                                                 |
| Admin REST API | `GET/POST /admin/workspaces`, `GET/PUT/DELETE /admin/workspaces/{id}`, `PUT/POST /admin/workspaces/{id}/members`, `DELETE /admin/workspaces/{id}/members/{email}`, `POST /admin/workspaces/{id}/{archive,unarchive,resync}` |
| CLI            | `list-workspaces`, `show-workspace`, `create-workspace`, `update-workspace`, `set-workspace-members`, `archive-workspace`, `unarchive-workspace`, `resync-workspace`, `delete-workspace`                                    |
| MCP            | `list_workspaces`, `show_workspace`, `create_workspace`, `update_workspace`, `set_workspace_members`, `archive_workspace`, `unarchive_workspace`, `resync_workspace`, `delete_workspace`                                    |
| Webmail SPA    | `/workspaces` merkezi ve Takvim, Kişiler, Görevler sayfalarında `?owner=` seçici                                                                                                                                            |
| Protokoller    | IMAP (`Other Users`), CalDAV (Takvim ve Görevler `VTODO`), CardDAV (Kişiler), JMAP paylaşılan hesaplar, EWS, MAPI/HTTP                                                                                                      |

## Arşivleme ve Güvenli Silme

- **Arşivle / Etkinleştir**: Çalışma alanını salt okunur (`archived`) ve etkin (`active`) modlar arasında taşır.
- **Silme**: Varsayılan olarak (`delete_mailbox=false`) çalışma alanı kaydını siler, üye izinlerini temizler (`MemberID > 0`), ancak paylaşılan posta kutusunu ve `Default`/`Anonymous` free/busy kayıtlarını korur. Posta kutusunu da silmek için `delete_mailbox=true` (`--delete-mailbox`) verilir (Litigation Hold altındaysa reddedilir).
