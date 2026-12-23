---
title: Posta Etkin Genel Klasörler
---

# Posta Etkin Genel Klasörler

Seçili Public Folder'lar birincil SMTP adresi ve alias tanımlarıyla doğrudan e-posta alabilir, açık `Send As` yetkisi verilen kullanıcıların bu adres adına yanıt vermesini destekler ve dağıtım listesi üyesi olarak kullanılabilir.

## Davranış

- **Doğrudan teslim:** Birincil SMTP adresine, alias adreslerine veya aktif domain alias adreslerine gelen iletiler doğrudan ilgili genel klasöre düşer (küme içindeki uzak pod'lara da bridge üzerinden yazılır).
- **Gönderici doğrulaması:** Varsayılan `require_auth: true` ayarı kimlik doğrulamasız harici SMTP gönderimlerini `550 5.7.1` ile reddeder. Klasör bazında kapatılarak dış gönderime açılabilir.
- **Çakışma koruması:** Birincil adres ve alias'lar posta kutusu, alias, alternatif ad, masked email ve spam trap adresleriyle çakışamaz.
- **Açık Send As:** Yalnızca aynı kurum içindeki `send_as_users` listesine eklenen kullanıcılar Webmail, SMTP MSA, EWS ve ActiveSync üzerinden bu adres adına gönderim yapabilir. Klasör ACL rolleri (`Owner`, `Author`) tek başına `Send As` vermez.
- **Gönderilmiş kopya:** Yanıtların kopyası her zaman gönderenin kendi `Sent Items` klasörüne kaydedilir. `copy_sent_to_folder` açılırsa genel klasöre de okunmuş bir kopya eklenir.
- **Dağıtım listeleri:** Klasörün SMTP adresi herhangi bir dağıtım listesine üye olarak eklenebilir.

## Yönetim API, CLI ve MCP

- REST endpoint'leri: `GET /admin/public-folders/{fid}/mail`, `PUT /admin/public-folders/{fid}/mail`, `DELETE /admin/public-folders/{fid}/mail`.
- CLI komutları: `show-public-folder-mail`, `set-public-folder-mail`, `disable-public-folder-mail`.
- MCP tool'ları: `show_public_folder_mail`, `set_public_folder_mail`, `disable_public_folder_mail`.
