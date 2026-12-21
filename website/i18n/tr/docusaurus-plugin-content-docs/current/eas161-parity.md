---
id: eas161-parity
title: ActiveSync (EAS) 16.1 Paritesi
sidebar_label: EAS 16.1 Paritesi
description: ActiveSync 16.1 takvim ekleri, SmartForward takvim yönlendirme, Tasks/Notes yineleme paritesi ve ResolveRecipients sertifika ile fotoğraf çözümlemesi.
keywords: [ActiveSync, EAS 16.1, takvim ekleri, SmartForward, Tasks yineleme, Notes, ResolveRecipients, S/MIME]
---

# ActiveSync (EAS) 16.1 Paritesi

hermEX, Exchange ActiveSync 16.0 ve 16.1 için takvim ekleri, takvim daveti yönlendirme, tam Tasks ve Notes yineleme alanları ile `ResolveRecipients` S/MIME sertifika ve fotoğraf çözümleme desteği sunar.

## Takvim Ekleri (`Sync`, `GetAttachment`, `ItemOperations`)

`MS-ASProtocolVersion: 16.0` veya `16.1` kullanan istemciler, mevcut posta kutusu yönetilen ek deposu üzerinden takvim eklerini yönetebilir:

- `Sync` `Add` ve `Change` komutları, `Add` (`ClientId`, `DisplayName`, `Content`, isteğe bağlı `ContentType`) ve `Delete` (`FileReference`) içeren `airsyncbase:Attachments` öğelerini işler.
- Yanıtlar yüklenen her `ClientId` değerini sunucu `FileReference` (`cal:<collectionId>:<objectId>:<managedId>`) kimliğine eşler.
- `GetAttachment` ve `ItemOperations` `Fetch`, `cal:` referanslarını yalnızca kimliği doğrulanmış posta kutusu ve sahip takvim klasörü kapsamında döndürür.
- `ItemOperations` `Fetch` ayrıca `Calendar`, `Contacts`, `Tasks` ve `Notes` öğelerini `Options/Schema` ve `airsyncbase:BodyPreference` desteğiyle getirir.
- Ek yüklemeleri etkin `SyncPolicy` içindeki `AttachmentsEnabled` ve `MaxAttachmentSize` kurallarını uygular, `16.0+` protokolünü zorunlu tutar, base64 veriyi doğrular, `Delete` sırasında sahipliği denetler ve hata durumunda kısmi ekleri geri alır (Sync Status `6` veya `8`).

## Takvim Yönlendirme (`SmartForward`)

`SmartForward`, istemci MIME oluşturmadan EAS 16.0/16.1 yapılandırılmış takvim yönlendirmesini destekler:

- İstemci `Source` (`FolderId`, `ItemId` veya `LongId`, isteğe bağlı `InstanceId`), `Forwardees/Forwardee` (`Name`, `Email`) ve isteğe bağlı `airsyncbase:Body` gönderir.
- Doğrulamalar `16.0+` protokol sürümünü (Status `103`), `Mime`/`SaveInSentItems`/`ReplaceMime`/`rm:TemplateID` ile birlikte kullanım yasağını (Status `178`), geçerli `Forwardees` listesini (Status `179`), geçerli `InstanceId` tarih-saatini (Status `104`), yinelenen seri koşulunu (Status `146`), kaynak varlığını (Status `150`) ve takvim mesaj sınıfını (Status `121`) denetler.
- hermEX, `oxcmail.Options` üzerinden RFC 5546 iTIP `text/calendar; charset=utf-8; method=REQUEST` MIME alternatifini ve mevcut takvim eklerini giden e-postaya ekler, kaynak öğeye `NoteVerbForward` yazar, `Sent Items` kopyası saklar ve yönlendiren kişi organizatör değilse organizatöre bildirim gönderir.

## Tasks ve Notes Yineleme Paritesi

- **Tasks (`[MS-ASTASK]`)**: Yineleme türleri `0` (günlük), `1` (haftalık), `2` (aylık), `3` (aylık n'inci hafta günü), `5` (yıllık) ve `6` (yıllık n'inci hafta günü) ile birlikte `Start`, `Regenerate`, `DeadOccur` (`PidLidTaskDeadOccurrence`), `CalendarType`, `IsLeapMonth`, `FirstDayOfWeek` (`Type=1` için zorunlu), `OrdinalDate`, `SubOrdinalDate` ve `PidLidTaskFRecurring` alanlarını kayıpsız taşır. Geçersiz `Type`, `1..5` dışı veya yanlış türde `WeekOfMonth` ve `2,3,5,6` dışı `CalendarType` Sync Status `6` döndürür.
- **Notes (`[MS-ASNOTE]`)**: `IPM.StickyNote` ve `IPM.StickyNote.*` alt sınıflarını, HTML ve düz metin `airsyncbase:Body` tercih ve kısaltmasını, kompakt `LastModifiedDate` (`YYYYMMDDThhmmssZ`) biçimini ve boş `<notes:Categories/>` ile kategori temizlemeyi destekler.

## `ResolveRecipients` Sertifika ve GAL Fotoğraf Paritesi

- `[MS-ASWBXML]` code page `0x0A` içindeki `Certificates`, `Certificate`, `MiniCertificate`, `CertificateRetrieval` (`1` yok, `2` tam DER, `3` mini-sertifika), `MaxCertificates` (`0..9999`) ve `CertificateCount` token'larını destekler.
- Sertifikalar önce alıcının posta kutusu `SmimeIdentity` kaydından, ardından yönetilen dizin `SMIMEUserCert` (`active`) kaydından ve uzak pod'larda `podbridge.GetSmimeCert` üzerinden (`Homeserver` dahil) okunur.
- Süresi dolmuş veya bozuk sertifikalar Status `7`, `MaxCertificates` sınırı ise `CertificateCount` ile Status `8` döndürür. Sertifikalar yalnızca tekil (`total == 1`) eşleşmelerde eklenir.
