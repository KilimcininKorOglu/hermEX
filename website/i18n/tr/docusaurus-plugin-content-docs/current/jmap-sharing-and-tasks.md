---
title: JMAP Paylaşım, Principals ve Görevler (Tasks)
---

# JMAP Paylaşım, Principals ve Görevler (Tasks)

hermEX, **RFC 9670** (JMAP Sharing ve Principals) ile **`draft-ietf-jmap-tasks-07`** (JMAP for Task Lists) standartlarını doğrudan ortak dizin, klasör ACL kayıtları ve `internal/oxtask` MAPI görev modeli üzerinde uygular.

## Yetenekler (Capabilities)

- Oturum `capabilities` alanı şu anahtarları duyurur:
  - `urn:ietf:params:jmap:principals`
  - `urn:ietf:params:jmap:tasks`
  - `urn:ietf:params:jmap:tasks:parse`
- Hesap bazlı `accountCapabilities`:
  - Kişisel hesap: `urn:ietf:params:jmap:principals` (`currentUserPrincipalId`), `urn:ietf:params:jmap:principals:owner` (`accountIdForPrincipal`, `principalId`), `urn:ietf:params:jmap:tasks` (`maxTaskListsPerTask: 1`, `minDateTime`, `maxDateTime`, `maxExpandedQueryDuration: "P365D"`, `mayCreateTaskList: true`) ve `urn:ietf:params:jmap:tasks:parse`.
  - Paylaşılan/delegate hesaplar: çağıranın birincil hesabına işaret eden `urn:ietf:params:jmap:principals:owner` ve en az bir görev klasörüne erişim varsa `urn:ietf:params:jmap:tasks` ile `urn:ietf:params:jmap:tasks:parse`.
- `urn:ietf:params:jmap:principals:owner`, RFC 9670 bölüm 1.5.2 gereği oturum seviyesindeki `capabilities` alanında yer almaz.

## Principals ve ShareNotifications (RFC 9670)

- `Principal/get` ve `Principal/query` yalnızca çağıranı ve kurum/ABP kapsamındaki dizin kayıtlarını (`individual`, `group`, `location`, `resource`) döndürür.
- `Principal/query`; `accountIds`, `email`, `name`, `text`, `type` ve `timeZone` filtreleri ile sıralamayı destekler.
- `Principal/changes` ve `Principal/queryChanges` dizin kaynaklı olduğu için `cannotCalculateChanges` döndürür (RFC 9670 bölüm 2.2 ve 2.5).
- `Principal/set` tüm `create`, `update` ve `destroy` çağrılarını `forbidden` ile reddeder (RFC 9670 bölüm 2.3); dizin kayıtları Admin Panel, CLI veya MCP üzerinden yönetilir.
- `shareWith` alanı `Mailbox`, `AddressBook`, `Calendar` ve `TaskList` nesnelerinde desteklenir:
  - `principalId` anahtarlarını yetki haritasına eşler (paylaşım yoksa `null`; sahip, `default` ve `anonymous` hariç tutulur).
  - Yalnızca çağıranın kapsamlı GAL listesinde yer alan `principalId` değerlerine yetki verilebilir; bilinmeyen, kurum dışı veya sahip `principalId` değerleri `invalidProperties` ile reddedilir.
  - Klasör sahibi yetkisi (`mayAdmin` / `mayShare`) gerektirir.
  - Değişiklikleri doğrudan klasör `permissions` tablosuna yazar (IMAP, MAPI, EWS, ActiveSync, CalDAV ve CardDAV ile ortaktır).
  - Yetkisi eklenen, değişen veya kaldırılan kullanıcıların posta kutusuna (ve koleksiyon silindiğinde) `ShareNotification` kaydı bırakır.
- `ShareNotification/get`, `ShareNotification/changes`, `ShareNotification/query` ve `ShareNotification/queryChanges` birincil hesap bildirimlerini sunar. `ShareNotification/set` yalnızca `destroy` işlemine izin verir; `create`/`update` isteklerini `forbidden` ile reddeder.

## TaskList ve Task Senkronizasyonu (`draft-ietf-jmap-tasks-07`)

- `internal/oxtask` ve `IPF.Task` klasörleri (`PrivateFIDTasks` ve özel görev klasörleri) üzerinde çalışarak JMAP, MAPI, EWS, ActiveSync, CalDAV (`VTODO`) ve Webmail eşitlemesini korur.
- `TaskList/get`, `TaskList/changes` ve `TaskList/set`:
  - `name`, `description`, `color`, `sortOrder`, `isSubscribed`, `isVisible`, `isDefault`, `timeZone`, `shareWith` ve `myRights` alanlarını destekler.
  - `onDestroyRemoveTasks` (`false` iken görev varsa `taskListHasTask` hatası) ve `onSuccessSetIsDefault` parametrelerini destekler.
  - Varsayılan `Tasks` klasörü silinemez.
- `Task/get`, `Task/changes`, `Task/set`, `Task/copy`, `Task/query`, `Task/queryChanges` ve `Task/parse`:
  - JSCalendar `Task` alanlarını (`title`, `description`, `start`, `due`, `estimatedDuration`, `percentComplete`, `progress`, `progressUpdated`, `priority`, `privacy`, `keywords`, `recurrenceRules`, `recurrenceOverrides`, `alerts`, `locations`, `links`, `sortOrder`, `useDefaultAlerts`, `timeZone`, `showWithoutTime`) destekler.
  - Saklanan görevlerde `method` alanını ve `start`/`due` olmadan `timeZone`/`showWithoutTime` kullanımını reddeder; paylaşılan listelerde `privacy` kurallarını (`private` maskeleme, `secret` gizleme, sahip dışı yazma/kopyalama engeli) uygular.
  - `Task/query`; `expandRecurrences` (`after` ve `before` içeren `FilterCondition` ve `P365D` üst sınırı; aşımında `expandDurationTooLarge`), filtreleme (`inTaskList`, `after`, `before`, `progress`, `text`, `title`, `description`, `uid`) ve boş isteğe bağlı alanları sona alan sıralamayı destekler.
  - `Task/parse` yüklenen `VTODO` iCalendar blob verilerini JSCalendar `Task` nesnelerine dönüştürür (varsa `method` alanını korur).
- `StateChange` push bildirimleri `TaskList`, `Task` ve `ShareNotification` türlerini kapsar.
