---
id: mapi-outlook-sync
title: MAPI / Outlook SearchFolder, QuickSteps ve Kategori Senkronizasyonu
sidebar_label: MAPI / Outlook Sync
description: Kalıcı arama klasörleri, Hızlı Adımlar (QuickSteps) ve renkli kategori listesinin Outlook (MAPI/HTTP, RPC/HTTP), EWS ve Webmail arasında çift yönlü senkronizasyonu.
keywords: [MAPI, Outlook, SearchFolder, SFInfo, QuickSteps, CategoryList, MS-OXOSRCH, MS-OXOCFG, MS-OXOSFLD]
---

# MAPI / Outlook SearchFolder, QuickSteps ve Kategori Senkronizasyonu

hermEX, kalıcı arama klasörlerini (`SearchFolder`), Hızlı Adımları (`QuickSteps`) ve renkli ana kategori listesini (`CategoryList`) masaüstü Outlook istemcileri (MAPI/HTTP ve RPC/HTTP), EWS ve Webmail arasında standart Exchange posta kutusu yapılarıyla çift yönlü senkronize eder.

## Kalıcı Arama Klasörleri (`[MS-OXOSRCH]`)

- Arama klasörü tanımları `Common Views` klasöründe `IPM.Microsoft.WunderBar.SFInfo` sınıflı FAI mesajları olarak saklanır.
- `Finder` altındaki aktif arama klasörleri, eşleşen `SearchFolderID` (16 byte GUID) ve `SearchFolderTag` (4 byte sürüm sayacı) içeren `PidTagExtendedFolderFlags` (`0x36DA0102`) özelliği taşır.
- İkili `PidTagSearchFolderDefinition` (`0x68450102`) yapısı sürüm (`0x04100000`), depolama bayrakları, `FolderList2` (`EntryList`) ve 32 bit `SearchRestriction` verisini kodlar.
- Webmail veya EWS üzerinden arama klasörü oluşturma, yeniden adlandırma, güncelleme ve silme işlemleri hem `Finder` konteynerini hem `Common Views` içindeki `SFInfo` tanımını otomatik günceller.
- Outlook tarafından yüklenen ve henüz aktif konteyneri olmayan `SFInfo` tanımları EWS veya Webmail listeleme sırasında otomatik olarak aktif `Finder` konteynerine dönüştürülür.

## Hızlı Adımlar (`IPM.Microsoft.CustomAction`)

- Hızlı Adımlar, `PidTagAdditionalRenEntryIdsEx` (`0x36D90102`) içinde `0x8007` (`RSF_PID_COMBINED_ACTIONS`) kimliğiyle işaret edilen gizli `Quick Step Settings` (`IPF.Configuration`, `PidTagAttrHidden = true`) klasöründe tutulur.
- Her Hızlı Adım, `IPM.Microsoft.CustomAction` sınıflı bir FAI mesajıdır ve `PidTagRoamingXmlStream` (`0x7C080102`) içinde UTF-8 `<CombinedAction>` XML belgesi taşır.
- Outlook tarafından yazılan tanınmayan XML öznitelikleri, alt düğümleri ve MAPI özellikleri güncellemeler sırasında birebir korunur.
- Webmail `/api/v1/quick-steps` (`GET`, `POST`, `PUT /{id}`, `DELETE /{id}`, `POST /{id}/run`) `endpoint`'lerini sunar; `move`, `copy`, `mark_read`, `mark_unread`, `flag`, `clear_flag`, `categorize`, `archive`, `delete`, `reply` ve `forward` aksiyonları desteklenir.
- `reply` ve `forward` aksiyonları `Drafts` klasöründe önceden doldurulmuş bir sunucu taslağı oluşturur ve ileti oluşturma ekranını bu taslakla açar.

## Ana Kategori Listesi (`[MS-OXOCFG]` 2.2.5.2.2)

- Kategoriler `Calendar` klasöründe `IPM.Configuration.CategoryList` sınıflı bir FAI mesajında, `xmlns="CategoryList.xsd"` bildirimli `PidTagRoamingXmlStream` belgesi olarak saklanır.
- Webmail düzenleyicisi Outlook'un sabit 25 renkli paletini (`0..24`), "Renk yok" (`-1`) seçeneğini ve `Ctrl+F2` ile `Ctrl+F12` arasındaki klavye kısayollarını (`1..11`) destekler.
- İsimler `[MS-OXOCFG]` kurallarına göre doğrulanır (boş olamaz, en fazla 255 karakter, virgül içeremez). Eksik GUID, zaman damgası ve oturum sayaçları otomatik üretilir; mevcut Outlook verileri korunur.

## MAPI ROP İyileştirmeleri

- `RopGetContentsTable`, `TableFlags` `0x02` (`MAPI_ASSOCIATED`) bayrağını ve associated tablolar için satır bazlı bildirimleri destekler.
- `RopSetProperties`, `RopDeleteProperties` ve `RopOpenStream` klasör (`FrightsOwner`) ve özel posta kutusu sahibi store nesnelerini destekler; korumalı sunucu özellikleri (`0x666A`, `0x666E`, `0x6672`, `0x6772..0x677F`) `ecAccessDenied` ile korunur.
- `RopEmptyFolder` ve `RopHardDeleteMessagesAndSubfolders`, `WantDeleteAssociated` bayrağını uygular.
- `RopSetSearchCriteria`, `RESTART_SEARCH` ayarlıyken eşleşen aboneliklere `fnevSearchComplete` (`0x0080`) bildirimi gönderir.

## Admin Panel, CLI ve MCP Yönetimi

Yöneticiler, hem tekil hem çoklu pod posta kutularında (dahili `podbridge` RPC üzerinden) kullanıcıların kalıcı search folder, QuickSteps ve kategori listesini inceleyip yönetebilir:

- **RBAC**: `SystemAdmin` ve hedef kullanıcının `DomainAdmin` rolü tam okuma/yazma yetkisine sahiptir. `SystemAdminRO`, hedef domain'in `DomainAdminRO` rolü ve `Helpdesk` (`ResetPasswd`) yalnızca okuma yetkisine sahiptir.
- **Admin REST API**:
  - `GET/POST /admin/users/{email}/search-folders`, `PUT/DELETE /admin/users/{email}/search-folders/{id}`
  - `GET/POST /admin/users/{email}/quick-steps`, `PUT/DELETE /admin/users/{email}/quick-steps/{id}`
  - `GET/PUT /admin/users/{email}/categories`
- **Admin Web UI**: Kullanıcı detayı posta sekmesinde (`/admin/ui/users/{email}/outlook-sync`) CSRF korumalı ve yetki duyarlı formlarla yer alır.
- **CLI (`hermex-admin`)**: `list-user-search-folders`, `create-user-search-folder`, `update-user-search-folder`, `delete-user-search-folder`, `list-user-quick-steps`, `create-user-quick-step`, `update-user-quick-step`, `delete-user-quick-step`, `list-user-categories`, `set-user-categories`.
- **MCP araçları**: `list_user_search_folders`, `create_user_search_folder`, `update_user_search_folder`, `delete_user_search_folder`, `list_user_quick_steps`, `create_user_quick_step`, `update_user_quick_step`, `delete_user_quick_step`, `list_user_categories`, `set_user_categories`.
