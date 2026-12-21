---
title: Çakışma Çözümleme ve Öğe Sürümleme
description: Paylaşılan posta kutuları ve Public Folder öğeleri için iyimser kilit (ETag / ChangeKey) ve ekleme tabanlı sürüm geçmişi.
---

hermEX; paylaşılan kişi, takvim etkinliği, görev ve Public Folder iletilerini iyimser kilit (`ETag` / `ChangeKey`) ve ekleme tabanlı sürüm geçmişi (`item_revisions`) ile eşzamanlı ezilmelere karşı korur.

## Davranış

- Her kişi, etkinlik, görev ve Public Folder iletisi `etag` (tırnak içinde değişim numarası, örneğin `"42"`) ve `changeKey` (`"42"`) alanlarını döndürür.
- Güncelleme ve silme istekleri `If-Match`, `expectedEtag` veya `expectedChangeKey` kabul eder.
- Gönderilen kilit güncel `change_number` ile eşleşmediğinde Webmail API **HTTP `409 Conflict`** ve `{error, currentEtag, currentChangeKey, currentItem, lastEditor, lastModified, conflicts}` gövdesini döndürür.
- Admin ayarlarında `require_lock` etkinleştirildiğinde kilit içermeyen güncelleme ve silme istekleri **HTTP `428 Precondition Required`** alır.
- Düzenleme geçmişi ayrı `item_revisions` SQLite tablosunda tutulur; eDiscovery yasal muhafaza kopyaları (`message_versions`) bu temizlikten etkilenmez.
- Eski bir sürümü geri yükleme ekleme tabanlıdır: iyimser kilidi doğrular, eski veriyi yazar ve `source="restore"` ile yeni bir sürüm ekler.

## Protokol Uyumu

| Protokol           | İyimser kilit                                                                                                                | Sürüm kaynağı                        |
|--------------------|------------------------------------------------------------------------------------------------------------------------------|--------------------------------------|
| Webmail API ve SPA | `If-Match` / `expectedChangeKey`, HTTP `409` / `428`, alan bazlı birleştirme penceresi                                       | `webmail`, `publicfolder`, `restore` |
| CalDAV / CardDAV   | `If-Match`, HTTP `412`                                                                                                       | `caldav`, `carddav`                  |
| EWS                | `ChangeKey`, `AutoResolve` daha yüksek `Sensitivity` değerini korur (`[MS-OXWSCORE]` 2.2.4.12) ve `ConflictResults` döndürür | `ews`                                |
| MAPI / ROP         | `RopSaveChangesMessage`, `ecObjectModified` (`0x80040109`, `[MS-OXCDATA]` 2.4 / `[MS-OXCMSG]` 3.2.5.3) döndürür              | `mapi`                               |
| ActiveSync         | Nesne düzenlemelerini kaydeder                                                                                               | `eas`                                |
| JMAP               | Kişi ve takvim düzenlemelerini kaydeder                                                                                      | `jmap`                               |

## Yönetici Kontrolleri

- **Admin Panel**: Ayarlar -> Çakışma Çözümleme ve Öğe Sürümleme (`enabled`, `include_personal`, `require_lock`, `max_revisions_per_item`, `retention_days`, manuel temizleme).
- **REST API**: `GET/PUT /admin/item-version-settings`, `GET /admin/item-versions/revisions`, `POST /admin/item-versions/prune`.
- **CLI**: `show-item-version-settings`, `set-item-version-settings`, `list-item-revisions`, `prune-item-revisions`.
- **MCP**: `show_item_version_settings`, `set_item_version_settings`, `list_item_revisions`, `prune_item_revisions`.
- **Bildirimsel Yapılandırma**: `item_versioning` bölümü dışa aktarılır, farkı alınır ve uygulanır.

## Varsayılanlar ve Sınırlar

| Ayar                     | Varsayılan | Sınır       |
|--------------------------|------------|-------------|
| `enabled`                | `true`     | boolean     |
| `include_personal`       | `false`    | boolean     |
| `require_lock`           | `false`    | boolean     |
| `max_revisions_per_item` | `50`       | `1`..`500`  |
| `retention_days`         | `90`       | `1`..`3650` |
