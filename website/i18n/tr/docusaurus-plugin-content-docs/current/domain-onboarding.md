---
title: Self-Service Domain Onboarding
description: Aktivasyon öncesinde DNS TXT ile domain sahipliğini doğrulayın ve DKIM, Otomatik DNS Sync ile ACME sertifika kurulumunu otomatik tetikleyin.
---

# Self-Service Domain Onboarding

Self-service domain onboarding, yöneticilerin (ve etkinleştirildiğinde isteğe bağlı olarak dış kiracıların) DNS TXT sahiplik doğrulamasıyla yeni domain ve kurum kaydetmesini sağlar. Doğrulanmamış domainler aktif `domains` tablosuna yazılmaz; bu nedenle SMTP, IMAP, POP3, Webmail, GAL, OAB ve ACME sahiplik onaylanana kadar bu domainleri görmezden gelir.

## Sahiplik Doğrulama

Her onboarding talebi şunları üretir:

- `_hermex-verify.<domain>` altında bir DNS TXT kayıt adı.
- `hermex-verification=<token>` olarak yayınlanacak 64 karakterlik rastgele hex token.
- Genel durum sorgulaması için yalnızca SHA-256 özeti (`status_token_hash`) saklanan ayrı bir opak `status_token`.

İlk yönetici kullanıcı adı ve parolası girildiğinde parola `password_policy_settings` kurallarına göre denetlenir ve kayıttan önce `sha512-crypt` ile NT hash olarak saklanır. Düz metin parola veritabanına yazılmaz.

## Doğrulama Sonrası Otomasyon

DNS TXT kaydı eşleştiğinde (sabit zamanlı karşılaştırma ile):

1. **Atomik Aktivasyon**: `create_org` açıksa yeni kurumu oluşturur, domaini `domain_status = 0` ile ekler, kiracı `max_domains` kotasını atomik olarak kontrol ederek kuruma bağlar, ilk yönetici posta kutusunu ve rolünü (`org` veya `domain`) tanımlar ve aynı domain için bekleyen diğer talepleri `superseded` yapar.
2. **DKIM Anahtar Üretimi** (`auto_dkim`): Mevcut anahtar yoksa `hermex` seçicisiyle bir RSA imzalama anahtarı üretir. İmzalamayı DKIM TXT kaydı DNS üzerinde doğrulanana kadar kapalı tutar.
3. **Otomatik DNS Sync** (`auto_dns_sync`): Açıkça seçilmiş veya domain ile eşleşen etkin bir DNS sağlayıcısı varsa `default_dns_sync_mode` (`auto_repair` veya `detect_only`) ile `DomainDNSSyncPolicy` oluşturur ve hemen senkronizasyon çalıştırır. `auto_repair` sonrasında DKIM TXT kaydı DNS sorgusuyla doğrulandığında imzalama otomatik etkinleştirilir.
4. **ACME Reconcile** (`auto_acme`): `TriggerACMEReconcile()` çağrısıyla gateway'in yeni domain için sertifika almasını tetikler.

Kurulum adımları best-effort çalışır: bir adım başarısız olursa veya DNS yayılımı henüz tamamlanmadıysa domain aktif kalır ve **Kurulumu tekrar dene** ile yeniden çalıştırılabilir.

## Ayarlar

Ayarlar `domain_onboarding_settings` tablosunda tutulur ve yeniden başlatma gerekmeden dinamik olarak okunur:

| Alan                     | Varsayılan    | Açıklama                                                                            |
|--------------------------|---------------|-------------------------------------------------------------------------------------|
| `enabled`                | `true`        | Periyodik arka plan DNS TXT doğrulama worker'ını (`LockDomainOnboarding`) açar.     |
| `public_signup_enabled`  | `false`       | `/admin/ui/register-domain` ve `/admin/onboarding/public` genel kayıt akışını açar. |
| `check_interval_minutes` | `5`           | Otomatik TXT sorguları arasındaki minimum dakika (1 ile 1440 arası).                |
| `token_ttl_hours`        | `168`         | Bekleyen doğrulama token'ının geçerlilik süresi (1 ile 720 saat arası).             |
| `auto_dkim`              | `true`        | Aktivasyonda ilk DKIM anahtarını üretir ve DNS doğrulandıktan sonra açar.           |
| `auto_dns_sync`          | `true`        | Eşleşen sağlayıcı varsa Otomatik DNS Sync politikasını kurar ve çalıştırır.         |
| `auto_acme`              | `true`        | Aktivasyonda ACME sertifika reconcile tetikler.                                     |
| `default_dns_sync_mode`  | `auto_repair` | Yeni domainlere uygulanan mod (`auto_repair` veya `detect_only`).                   |

## Yönetim Paneli, REST API, CLI ve MCP

- **Yönetim Paneli**: `/admin/ui/onboarding` (SystemAdmin ve kapsamlı OrgAdmin); genel kayıt sayfası `/admin/ui/register-domain` (`public_signup_enabled` kapalıyken `403` döner).
- **REST API**:
  - `GET / PUT /admin/onboarding/settings`
  - `GET / POST /admin/onboarding/requests`
  - `GET /admin/onboarding/requests/{id}`
  - `POST /admin/onboarding/requests/{id}/verify`
  - `POST /admin/onboarding/requests/{id}/retry`
  - `POST /admin/onboarding/requests/{id}/cancel`
  - `POST /admin/onboarding/sweep`
  - Genel API (`public_signup_enabled` ve rate limit ile korunur): `POST /admin/onboarding/public`, `GET /admin/onboarding/public/{statusToken}`, `POST /admin/onboarding/public/{statusToken}/verify`.
- **CLI (`hermex-admin`)**:
  - `onboarding-settings`
  - `set-onboarding-settings [seçenekler]...`
  - `list-domain-onboarding [--status=S] [--org-id=N] [--limit=N]`
  - `show-domain-onboarding <id>`
  - `create-domain-onboarding <domain> [seçenekler]...`
  - `verify-domain-onboarding <id>`
  - `retry-domain-onboarding <id>`
  - `cancel-domain-onboarding <id>`
  - `run-domain-onboarding-sweep`
- **MCP araçları**: `show_domain_onboarding_settings`, `set_domain_onboarding_settings`, `list_domain_onboarding`, `show_domain_onboarding`, `create_domain_onboarding`, `verify_domain_onboarding`, `retry_domain_onboarding`, `cancel_domain_onboarding`, `run_domain_onboarding_sweep`.
