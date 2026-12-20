---
id: mailtips
title: MailTips (MS-OXWMT) ve Webmail İleti Oluşturma Uyarıları
sidebar_label: MailTips
description: EWS SOAP, çoklu pod RPC, dağıtım listesi moderasyonu ve gerçek zamanlı Webmail uyarı bandı ile tam MS-OXWMT GetMailTips desteği.
keywords: [MailTips, GetMailTips, MS-OXWMT, EWS, Webmail, CustomMailTip, IsModerated, MailboxFull]
---

# MailTips (MS-OXWMT) ve Webmail İleti Oluşturma Uyarıları

hermEX, ortak değerlendirme motoru (`internal/mailtips`) üzerinden hem EWS SOAP (`/EWS/Exchange.asmx`) hem de Webmail (`POST /api/v1/mail/mailtips`) katmanında tam `[MS-OXWMT]` `GetMailTips` desteğini sunar.

## Desteklenen MailTips Türleri

- **OutOfOffice (`OutOfOfficeMessage`)**: Etkin dahili otomatik yanıt metni ve varsa RFC 3339 zaman aralığı (`Duration`).
- **MailboxFull (`MailboxFullStatus`)**: Yerel veya uzak pod'daki alım kotası (`PR_PROHIBIT_RECEIVE_QUOTA`) doluluk durumunu `podbridge` üzerinden hesaplar.
- **CustomMailTip (`CustomMailTip`)**: Kullanıcı, paylaşımlı posta kutusu, oda, ekipman ve dağıtım listesi için `users.custom_mail_tip` alanında saklanan özel uyarı (en fazla 1.750 karakter).
- **Üye Sayıları (`TotalMemberCount`, `ExternalMemberCount`)**: Dağıtım listeleri için döngü korumalı, özyinelemeli benzersiz üye ve harici üye sayıları.
- **MaxMessageSize (`MaxMessageSize`)**: Canlı `message_size_settings` sınırı (sınırsız `0` ayarında döndürülmez).
- **DeliveryRestricted (`DeliveryRestriction`)**: Askıya alınmış hesaplar, dağıtım listesi gönderim kısıtları, yalnızca adres koşullu `TransportRule` engel/düşürme kuralları ve yönlendirme matrisi red/düşürme kuralları.
- **IsModerated (`ModerationStatus`)**: Dağıtım listesi `moderation_enabled` ayarı (moderatörler veya açık liste yoksa sahip hariç) ve yalnızca adres koşullu moderasyon kuralları.
- **InvalidRecipient (`InvalidRecipient`)**: Geçersiz domain, kapsam içi bilinmeyen `EX` adresi veya aynı kiracı kapsamındaki bilinmeyen adresler (farklı kiracı alan adları harici gibi görünür).
- **Scope (`Scope`)**: Dahili için `2`, harici için `4`.
- **PendingMailTips**: Uzak pod veya store erişilemez olduğunda değerlendirilemeyen ipuçlarını bildirir.

## Dağıtım Listesi Moderasyonu

Bir dağıtım listesinde `moderation_enabled` açıldığında, moderatör dışındaki gönderenlerden gelen SMTP ve submission iletileri mevcut moderasyon kuyruğunda (`moderation_queue`) bekletilir.

## Admin Panel, CLI ve MCP

- **Admin Panel**: `/admin/ui/users/{email}` üzerinden `Özel MailTip`, `/admin/ui/mlists/{addr}` üzerinden `Özel MailTip` ve `Moderasyon` ayarları yönetilir (REST: `PUT /admin/mlists/{addr}/mailtip`, `PUT /admin/mlists/{addr}/moderation`).
- **CLI (`hermex-admin`)**:
  - `update-user <email> --custom-mail-tip="<metin>"`
  - `set-mlist-mailtip <email> <metin|none>`
  - `set-mlist-moderation <email> <on|off> [moderatörler...]`
- **MCP**:
  - `update_user` (`custom_mail_tip`)
  - `set_mlist_mailtip`
  - `set_mlist_moderation`
  - `show_mlist` yanıtı `custom_mail_tip`, `moderation_enabled` ve `moderators` alanlarını döndürür.

## Webmail İleti Oluşturma Bandı

Webmail Compose ekranı alıcı veya gönderen değiştikçe 300ms debounce ile `POST /api/v1/mail/mailtips` çağrısı yapar ve uyarıları Gönder butonunu kilitlemeden kapatılabilir bantta gösterir.
