---
id: sender-macros-shortcuts
title: Gönderen Bazlı Hızlı Eylem Makroları ve Klavye Kısayol Profilleri
sidebar_label: Gönderen Makroları ve Kısayollar
sidebar_position: 37
description: hermEX, Gmail, Outlook ve Vim kısayol profilleri arasında geçiş yapın; tek tıkla ve onaylı gönderen temizleme makrolarını çalıştırın.
keywords: [hermEX klavye kısayolları, Vim kısayolları, Gmail kısayolları, Outlook kısayolları, gönderen temizleme, toplu arşivleme engelleme abonelikten çıkma]
---

# Gönderen Bazlı Hızlı Eylem Makroları ve Klavye Kısayol Profilleri

Webmail, mevcut kısayol seviyesi seçicisinin yanında seçilebilir klavye kısayol profilleri ve eşleşen gönderen iletilerini tek onaylı adımda arşivleyen, silen, engelleyen ve abonelikten çıkaran makrolar sunar.

## Klavye Kısayol Profilleri

**Ayarlar -> Klavye Kısayolları** bölümünden hem kısayol seviyesini (`off`, `basic`, `extended`) hem de tuş profilini (`hermex`, `gmail`, `outlook`, `vim`) seçebilirsiniz. Ayar `PrWebmailSettings` içinde `GET`/`PUT /api/v1/settings/appearance` üzerinden `shortcutProfile` alanında saklanır.

PUT isteğinde `shortcutProfile` alanı gönderilmezse mevcut kayıt korunur. Tanınmayan değerler güvenli şekilde `hermex` olarak düzeltilir.

| Profil    | Gezinme                                  | Arşivle / Sil                   | Yıldız / Okundu / Okunmadı | Seç / Aç / Geri                          |
|-----------|------------------------------------------|---------------------------------|----------------------------|------------------------------------------|
| `hermex`  | `⌘1`–`⌘4`, `j`/`k`, `/`, `⌘K`            | `#` (sil)                       | `u` (okunmadı)             | `Enter`                                  |
| `gmail`   | `g i`/`s`/`t`/`d`/`a`, `j`/`k`, `/`      | `e` / `#`                       | `s`, `Shift+I`, `Shift+U`  | `x` / `o` veya `Enter`                   |
| `outlook` | `⌘1`–`⌘4`, `j`/`k` veya oklar, `/`       | `e` / `Delete`                  | `s`, `q`, `u`              | `x` / `Enter`                            |
| `vim`     | `g i`/`s`/`t`/`d`/`a`, `j`/`k`, `gg`/`G` | `e a` veya `E` / `d d` veya `x` | `m`, `Shift+I`, `u`        | `v` veya `Space` / `o`/`l`/`Enter` / `h` |

Herhangi bir giriş alanı dışındayken `?` tuşuna basarak etkin profilin kısayol penceresini açabilirsiniz. `extended` modunda `Shift+B` tuşu seçili veya açık ileti için gönderen temizleme penceresini açar.

## Gönderen Bazlı Hızlı Eylem Makroları

Gönderen temizleme makrolarına şu noktalardan erişilir:

- **Gelen Kutusu satır menüsü (`⋯`)**: **Göndereni temizle**
- **Toplu seçim çubuğu**: **Göndereni temizle** (tek gönderende doğrudan pencere, birden fazla gönderende açılır liste)
- **İleti okuma görünümü**: **Göndereni temizle** araç çubuğu menüsü

Pencere herhangi bir değişiklik yapmadan önce `POST /api/v1/mail/sender-macro` endpoint'ini `dryRun: true` ile çağırıp etkilenecek ileti sayısını ve klasörleri gösterir.

### API Sözleşmesi

Endpoint: `POST /api/v1/mail/sender-macro` (yalnızca oturum açmış kişisel posta kutusu sahibi; yetkisiz istekte `401`, paylaşılan posta kutusunda `403` döner).

İstek alanları:

```json
{
  "senderEmail": "news@example.org",
  "messageId": "inbox:42",
  "action": "archive_block_unsubscribe",
  "dryRun": true
}
```

Desteklenen `action` değerleri:

- `archive_all`: Eşleşen iletileri Arşiv'e taşır.
- `archive_block`: Eşleşen iletileri Arşiv'e taşır ve kişisel gönderen engelleme kuralı ekler.
- `archive_unsubscribe`: Eşleşen iletileri Arşiv'e taşır; politika ve başlıklar uygunsa RFC 8058 tek tıkla veya `mailto:` abonelikten çıkma isteği yürütür.
- `archive_block_unsubscribe`: Arşivler, göndereni engeller ve abonelikten çıkar.
- `delete_block`: Eşleşen iletileri Çöp Kutusuna taşır ve göndereni engeller.

### Kapsam ve Güvenlik Garantileri

- **Inbox** ve özel kullanıcı klasörleri taranır. **Sent**, **Drafts**, **Trash**, **Spam**, **Archive** ve **Snoozed** hariç tutulur.
- Tek işlemde en fazla `500` eşleşen ileti işlenir (fazlası varsa `capped: true` döner).
- `dryRun: true` tamamen salt-okunurdur: ileti taşımaz, alıcı kuralı yazmaz, abonelikten çıkma isteği göndermez ve `.eml` önbellek dosyası yazmaz.
- Bozuk JSON, desteklenmeyen aksiyon, eksik gönderen, çıplak domain, wildcard (`*`) ve kontrol karakterleri (`CR`/`LF`/`NUL`) `400` döner.
