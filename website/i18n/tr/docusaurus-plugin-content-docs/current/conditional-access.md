# Koşullu Erişim Politikaları (Conditional Access)

Koşullu Erişim, yeniden başlatma gerektirmeden 11 hermEX kimlik doğrulama yüzeyinin tamamında (`webmail`, `admin`, `imap`, `pop3`, `smtp`, `eas`, `ews`, `mapi`, `dav`, `jmap`, `sieve`) dinamik giriş kuralları uygular.

## Kapsam ve Birleştirme

Politikalar kurum (`org`), domain (`domain`) veya grup (`group`) kapsamındadır. Eşleşen tüm aktif politikalar `priority ASC, id ASC` sırasıyla AND (en kısıtlayıcı kazanır) mantığıyla birlikte değerlendirilir.

- **Protokol filtresi (`protocols`):** Boş bırakıldığında 11 yüzeyin tamamına uygulanır.
- **SystemAdmin muafiyeti (`exempt_system_admin`):** Varsayılan olarak kapalıdır (`false`).

## Kontroller

- **CIDR İzin/Engel (`allowed_cidrs`, `blocked_cidrs`):** IPv4 ve IPv6 adreslerini/prefix'lerini destekler. Eşleşen herhangi bir engelli CIDR erişimi reddeder.
- **GeoIP Ülke Kısıtlaması (`allowed_countries`, `blocked_countries`):** 2 harfli ISO ülke kodu kullanır ve Güvenlik Merkezi MMDB yolunu (`security_center_settings.geoip_mmdb_path`) paylaşır. Local/private IP'ler muaf tutulur; MMDB yoksa veya ülke çözülemezse fail-open çalışır.
- **Eski Basic Auth Kapatma (`block_basic_auth`, `block_basic_protocols`):** Mail istemci protokollerinde (`imap`, `pop3`, `smtp`, `eas`, `ews`, `mapi`, `dav`, `jmap`, `sieve`) parola ve app password girişini kapatıp yalnızca OAuth2 kabul eder.
- **OAuth2 Şartı (`require_oauth2`):** Mail protokollerinde `oauth2`, `webmail` ve `admin` yüzeylerinde `oauth2` veya `sso` zorunlu kılar.
- **2FA Şartı (`require_2fa`):** `webmail` ve `admin` girişlerinde kayıtlı TOTP veya Passkey gerektirir. Mail protokollerinde app password veya OAuth2 kabul eder, ham hesap parolasını reddeder.
- **Passkey Şartı (`require_passkey`):** `webmail` ve `admin` girişlerinde WebAuthn Passkey zorunlu kılar (TOTP fallback reddedilir). Mail protokollerinde OAuth2 zorunludur.

Uygulama/transactional mail API anahtarları (`apikey` / `hxtx_...`) kullanıcı politikalarına değil kendi gönderen listesi ve saatlik kota kısıtlarına tabidir.

## Yönetim Yüzeyleri

- **Admin UI:** `/admin/ui/conditional-access` (dry-run simülatör içerir)
- **REST API:** `GET/POST /admin/conditional-access`, `GET/PUT/DELETE /admin/conditional-access/{id}`, `POST /admin/conditional-access/{id}/toggle`, `POST /admin/conditional-access/evaluate`
- **CLI (`hermex-admin`):** `list-conditional-access`, `create-conditional-access`, `show-conditional-access`, `update-conditional-access`, `set-conditional-access-status`, `delete-conditional-access`, `eval-conditional-access`
- **MCP Araçları:** `list_conditional_access_policies`, `create_conditional_access_policy`, `show_conditional_access_policy`, `update_conditional_access_policy`, `set_conditional_access_status`, `delete_conditional_access_policy`, `evaluate_conditional_access`
