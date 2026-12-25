# Apple `.mobileconfig` ve Cihaz Kurulum Sihirbazı

hermEX, mevcut Thunderbird Autoconfig (`/.well-known/autoconfig/mail/config-v1.1.xml`) ve Outlook Autodiscover (`/autodiscover/autodiscover.xml`) yanında iOS, iPadOS ve macOS için imzalı Apple Configuration Profile (`.mobileconfig`) üretir.

## Profil Modları

iOS'ta çift senkronizasyonu ve macOS'ta desteklenmeyen ActiveSync yapısını önlemek için profiller iki ayrı mod sunar:

| Mod                  | Sorgu Parametresi                                    | İçerilen Payload'lar                                                                                                                                                                 | Desteklenen Platformlar |
|----------------------|------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|-------------------------|
| `suite` (varsayılan) | `mode=suite` (veya `components=imap,caldav,carddav`) | `com.apple.mail.managed` (IMAPS `993`, SMTPS `465`), `com.apple.caldav.account` (`443`, `/dav/principals/<email>/`), `com.apple.carddav.account` (`443`, `/dav/principals/<email>/`) | iOS, iPadOS, macOS      |
| `eas`                | `mode=eas` (veya `components=eas`)                   | `com.apple.eas.account` (`443`, SSL, isteğe bağlı `OAuth` / `OAuthSignInURL` / `OAuthTokenRequestURL`)                                                                               | iOS, iPadOS, visionOS   |

Tek profilde `eas` ile `imap`, `caldav` veya `carddav` birleştirme isteği HTTP `400` ile reddedilir. `mode=eas&platform=macos` isteği de HTTP `400` döner.

Üretilen profillerde düz metin parola yer almaz. Kullanıcı kurulum sırasında parolasını, uygulama parolasını (2FA açıksa) veya OAuth2 oturumunu etkileşimli olarak girer.

## PKCS#7 / CMS İmzalama

Profiller, sunucunun aktif TLS sertifikası kullanılarak DER kodlu CMS/PKCS#7 `SignedData` biçiminde (SHA-256) imzalanır:

1. `tls_certs` tablosundaki sertifikalar taranır (tam hostname eşleşmesi, tek etiketli wildcard `*.parent`, ardından varsayılan `""`).
2. Eşleşme yoksa `config.json` içindeki `tls_cert` ve `tls_key` dosyaları kullanılır.
3. Sertifika yoksa Admin Panel (**Ayarlar > Limitler > Apple .mobileconfig Profilleri**), CLI veya MCP üzerinden `allow_unsigned` açılmadığı sürece endpoint'ler fail-closed olarak HTTP `503` döner.

İndirilen profili yerelde OpenSSL ile doğrulayabilirsiniz:

```bash
openssl smime -verify -in example.com-suite.mobileconfig -inform der -noverify
```

## Endpoint'ler

### Oturumlu Webmail Endpoint'leri

- `GET /api/v1/device-setup`: hesap kurulum bilgilerini, protokol tablosunu, 2FA/uygulama parolası sayılarını, OAuth durumunu, imzalama hazırlığını ve keşif adreslerini döndürür.
- `GET /api/v1/device-setup/mobileconfig?mode=suite|eas&components=...&auth=auto|password|oauth2&platform=ios|macos`: oturum açmış kullanıcı için imzalı profili indirir. Domain için `mobileconfig_enabled` kapalıysa `403` döner.

### Herkese Açık Gateway Keşif Endpoint'leri

- `GET /mail/mobileconfig?emailaddress=<email>&mode=suite|eas`
- `GET /.well-known/apple/mobileconfig?emailaddress=<email>&mode=suite|eas`

Bu endpoint'ler yalnızca aktif ve `mobileconfig_enabled` değeri `true` olan barındırılan domain'ler (ve aktif domain alias'ları) için yanıt verir; diğer tüm durumlarda `404` döner.

## Yönetim, CLI, MCP ve GitOps

- **Domain bazlı anahtar:** `mobileconfig_enabled` varsayılan olarak `true` değerindedir (Admin Panel **Domain'ler > Detaylar**, REST `PUT /admin/domains/{id}` `mobileconfigEnabled`, CLI `update-domain --mobileconfig=on|off`, MCP `update_domain` ve GitOps `mobileconfig_enabled`).
- **Genel imzasız fallback ayarı:**
  - Admin REST: `GET /admin/mobileconfig/settings`, `PUT /admin/mobileconfig/settings` (`{"allow_unsigned": false}`)
  - CLI: `hermex-admin mobileconfig-settings`, `hermex-admin set-mobileconfig-settings --allow-unsigned=on|off`, `hermex-admin generate-mobileconfig <email> [--mode=suite|eas] [--components=...] [--auth=auto|password|oauth2] [--platform=ios|macos] [--out=PATH]`
  - MCP: `show_mobileconfig_settings`, `set_mobileconfig_settings`, `preview_mobileconfig`

## DNS Kayıtları

`.mobileconfig` kurulumu mevcut posta ve DAV DNS kayıtlarını (`mail.<domain>`, `_imaps._tcp`, `_submission._tcp`, `_caldavs._tcp`, `_carddavs._tcp`, `autodiscover.<domain>`, `autoconfig.<domain>`) yeniden kullanır. Yeni DNS kaydı gerekmez.
