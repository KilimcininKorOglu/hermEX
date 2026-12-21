---
id: autodiscover-automapping
title: Temsilci ve Paylaşılan Posta Kutuları için Autodiscover Otomatik Eşleme
sidebar_label: Autodiscover Auto-Mapping
description: MS-OXDSCLI AlternativeMailbox, MS-OXWSADISC AlternateMailboxes ve grantee bazlı opt-out ayarlarıyla Outlook otomatik posta kutusu bağlama.
keywords: [Autodiscover, otomatik eşleme, auto-mapping, delegate, shared mailbox, Outlook]
---

# Temsilci ve Paylaşılan Posta Kutuları için Autodiscover Otomatik Eşleme

hermEX, kullanıcının yetkili olduğu temsilci (`delegate`) ve paylaşılan (`shared`) posta kutularını Outlook Autodiscover yanıtında otomatik olarak yayınlar. Böylece Outlook bu kutuları kullanıcının birincil posta kutusu ve Online Archive ile birlikte sol panele otomatik bağlar.

## Kapsam ve Yetki Kuralları

- **Dahil edilen yetkiler**: Oturum açan kullanıcının ek depo sahibi (`PrAbStoreOwners`) veya temsilci (`PrAbDelegates`) olduğu, aynı kuruma ait posta kutuları.
- **Hariç tutulan yetkiler**: Yalnızca tekil klasör ACL yetkisi bulunan kutular otomatik eşlenmez. Farklı kurumlara ait posta kutuları hiçbir zaman yayınlanmaz.
- **Varsayılan davranış**: Otomatik eşleme varsayılan olarak açıktır. `auto_map` alanı ayarlanmamış eski kayıtlar otomatik eşlenmeye devam eder.

## Protokol Biçimleri

- **POX Autodiscover (`/autodiscover/autodiscover.xml`, `[MS-OXDSCLI]` §2.2.4.1.1.2.5)**:
  - `<Type>Delegate</Type>` ve `<DisplayName>` (`PR_DISPLAY_NAME`, yoksa SMTP adresi) içeren `<AlternativeMailbox>` kayıtları üretilir.
  - MAPI/HTTP isteklerinde (`X-MapiHttpCapability` header'ı varsa) yalnızca `<SmtpAddress>` döner; `<LegacyDN>` ve `<Server>` yazılmaz.
  - RPC/HTTP isteklerinde `<LegacyDN>` (`/o=hermex/ou=hermex/cn=Recipients/cn=<email>`) ve `<Server>` döner; `<SmtpAddress>` yazılmaz.
- **SOAP Autodiscover (`/autodiscover/autodiscover.svc`, `[MS-OXWSADISC]` §3.1.4.4.3.22)**:
  - `AlternateMailboxes` istendiğinde `AlternateMailboxCollectionSetting` altında varsa `Archive` ve tüm uygun `Delegate` kayıtları `Type`, `DisplayName`, `LegacyDN`, `Server`, `SmtpAddress` sırasıyla üretilir.
- **İkincil hedef sorgusu**:
  - Kimliği doğrulanmış istemci, depo sahibi veya temsilcisi olduğu bir kutu için `<EMailAddress>` (POX) veya `<Mailbox>` (SOAP) gönderirse, yanıt hedef kutunun `DisplayName`, `AutoDiscoverSMTPAddress` ve `MailboxId=<target>` değerlerini döndürür; iç içe `AlternativeMailbox` / `AlternateMailboxes` zinciri üretmez.
  - IMAP, POP3 ve SMTP `LoginName` değerleri daima kimliği doğrulanan kullanıcının adresi olarak kalır.
  - Yetkisiz, bilinmeyen veya başka kuruma ait adresler kullanıcının kendi kimliğine döner.
- **Çok pod'lu küme**: Uzak pod üzerindeki posta kutuları imzalı `shared-probe` endpoint'i ile sorgulanır; `IsOwner`, `IsDelegate` ve `AutoMap` durumları tüm pod'larda tutarlı çalışır.

## Otomatik Eşlemeyi Kapatma (Opt-Out)

| Yüzey                | Kontrol                                                                                                                               |
|----------------------|---------------------------------------------------------------------------------------------------------------------------------------|
| Admin Panel UI       | **Kullanıcılar -> `<sahip>` -> Temsilciler / Ek depo sahipleri**: her kayıt için **Outlook'ta otomatik bağla** seçeneğini değiştirin. |
| Admin REST API       | `GET /admin/users/{email}/delegate-settings` ve `PUT /admin/users/{email}/delegate-settings` (`{"grantee":"...","auto_map":false}`).  |
| CLI (`hermex-admin`) | `set-delegate-settings <owner> --delegate=<grantee> --auto-mapping=on\|off` ve `list-delegates <owner>`.                              |
| MCP                  | `set_delegate_settings` (`auto_map` boolean) ve `list_delegates` (`store_owners` ve `flags` dahil).                                   |
| Webmail              | **Ayarlar -> Temsilciler**: temsilci eklerken veya düzenlerken **Outlook'ta otomatik bağla** anahtarını kullanın.                     |
