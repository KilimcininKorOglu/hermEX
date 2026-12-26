---
title: Sieve Uzantıları (enotify, extlists, foreverypart/mime, mailboxid, fcc)
---

# Sieve Uzantıları

hermEX aşağıdaki Sieve uzantılarını ManageSieve, MTA teslimatı, IMAPSieve, JMAP ve ileti akış simülatöründe tutarlı biçimde duyurur ve çalıştırır.

## Desteklenen Yetenekler

| Yetenek                                                     | Standart           | Özet                                                                                                                                                                                                                                              |
|-------------------------------------------------------------|--------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `enotify`                                                   | RFC 5435, RFC 5436 | `notify`, `valid_notify_method`, `notify_method_capability` ve `set` üzerinde `:encodeurl` düzenleyicisi. `mailto:`, SSRF korumalı `https://` webhook (varsayılan kapalı) ve iç `push:` hedeflerini destekler.                                    |
| `extlists`                                                  | RFC 6134           | `address`, `envelope`, `header` ve `string` testlerinde `:list` eşleşmesi, `redirect :list`, `valid_ext_list` ve ManageSieve `EXTLISTS "urn tag"` satırı.                                                                                         |
| `foreverypart`, `mime`, `replace`, `enclose`, `extracttext` | RFC 5703           | MIME parçalarını derinlik öncelikli dolaşma (`foreverypart` / `break`), `:mime` / `:anychild` / `:type` / `:subtype` / `:contenttype` / `:param` testleri, `replace` (`Original-Subject` / `Original-From` korumalı), `enclose` ve `extracttext`. |
| `mailboxid`                                                 | RFC 9042           | Klasör yeniden adlandırmasına dayanıklı `fileinto :mailboxid` ve `mailboxidexists` (RFC 8474 `MAILBOXID` tabanlı). `:specialuse` ile birlikte kullanılamaz.                                                                                       |
| `fcc`                                                       | RFC 8580           | `vacation` ve `notify` tarafından üretilen iletilerin kopyasını kaydetmek için `:fcc` (ve `:mailboxid`, `:specialuse`, `:create`, `:flags`).                                                                                                      |

## Bildirim Yöntemleri (`enotify`)

- `mailto:<adres>` (zorunlu RFC 5436 yöntemi): `Auto-Submitted: auto-generated` ve döngü önleme (`X-Hermex-Forward`) başlıklarıyla bildirim e-postası gönderir.
- `https://<host>/...`: varsayılan olarak kapalıdır. Yönetim Paneli (**Sınırlar -> Sieve**) veya CLI (`set-sieve-settings --enotify-webhook-enabled=on`) ile açılabilir. `ENotifyWebhookAllowInternal` açık olmadığı sürece özel/loopback ağ adresleri `ssrfguard` ile engellenir.
- `push:<hedef>`: yapılandırıldığında iç push bildirim olayı üretir.
- İleti başına üst sınır `ENotifyMaxPerMessage` ayarıyla yönetilir (varsayılan `5`, aralık `1..32`).

## Harici Listeler (`extlists`)

ManageSieve `EXTLISTS "urn tag"` yeteneğini duyurur.

| URI                                                      | Kaynak                                                                      |
|----------------------------------------------------------|-----------------------------------------------------------------------------|
| `:addrbook:default` / `:addrbook:personal`               | Kullanıcının kişisel Kişiler klasörü                                        |
| `:addrbook:company`                                      | Kurum / domain GAL rehberi                                                  |
| `tag:hermex:mlist:<ad>`                                  | Dağıtım listesi üyeleri (yalın ad kullanıcı domaininde çözülür)             |
| `tag:hermex:list:allow` / `tag:hermex:list:block`        | Yönetici gönderici izin/engel kuralları                                     |
| `tag:hermex:extlist:<ad>` veya `urn:hermex:extlist:<ad>` | Merkezi `sieve_ext_lists` tablosu (domain öncelikli, sistem geneli yedekli) |

Merkezi harici listeleri Yönetim Paneli (**Sınırlar -> Harici Sieve listeleri**), REST (`/admin/sieve-ext-lists`), CLI (`list-sieve-ext-lists`, `get-sieve-ext-list`, `set-sieve-ext-list`, `set-sieve-ext-list-members`, `delete-sieve-ext-list`) veya MCP (`list_sieve_ext_lists`, `get_sieve_ext_list`, `set_sieve_ext_list`, `set_sieve_ext_list_members`, `delete_sieve_ext_list`) üzerinden yönetebilirsiniz.

## Örnek Script

```sieve
require ["enotify", "extlists", "foreverypart", "mime", "replace", "mailboxid", "fcc", "fileinto"];

if header :list "from" "tag:hermex:extlist:vip" {
    notify :fcc "Sent" :importance "1" :message "VIP ileti geldi" "mailto:alice@example.com";
    fileinto :mailboxid "F0123456789abcdef_2" "VIP";
    stop;
}

foreverypart {
    if header :mime :param "filename" :matches "Content-Disposition" "*.exe" {
        replace "Calistirilabilir ek politika geregi kaldirildi.";
        break;
    }
}
```
