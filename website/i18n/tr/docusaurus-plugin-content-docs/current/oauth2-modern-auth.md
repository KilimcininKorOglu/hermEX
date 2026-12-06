---
id: oauth2-modern-auth
title: OAuth2, OIDC ve SASL Modern Auth
sidebar_label: OAuth2 ve Modern Auth
sidebar_position: 9
description: hermEX protokollerinde harici IdP JWT/JWKS doğrulaması veya yerleşik OAuth2/OIDC PKCE sunucusu ile SASL OAUTHBEARER, XOAUTH2 ve HTTP Bearer kurulumu.
keywords: [hermEX OAuth2, OIDC, OAUTHBEARER, XOAUTH2, Modern Auth, PKCE S256, JWKS, Thunderbird Autoconfig, RFC 7628, RFC 8414]
---

# OAuth2, OIDC ve SASL Modern Auth

hermEX tüm posta ve Exchange uyumlu protokollerde standartlara dayalı **Modern Authentication (OAuth2 / OpenID Connect)** desteği sunar. Yöneticiler domain bazında **harici bir Identity Provider (IdP)** (Microsoft Entra ID, Keycloak, Okta veya Authentik) bağlayabilir, **yerleşik OAuth2/OIDC Authorization Server** (Authorization Code + PKCE `S256`) sunucusunu kullanabilir ya da her ikisini **hibrit modda** birlikte çalıştırabilir.

---

## Mimari ve Hibrit Mod

Her domain, yeniden kullanılabilir provider profillerine (`oauth_providers`) referans veren bağımsız bir MariaDB eşleştirmesine (`oauth_domain_bindings`) sahiptir:

1. **Harici IdP Doğrulaması**: Gelen `access_token` değerleri OIDC Discovery veya açıkça tanımlı `jwks_uri` üzerinden çekilen önbellekli JWKS anahtarlarıyla (`RS256`, `ES256`, `PS256`) bellek içinde doğrulanır. İsteğe bağlı **RFC 7662 Token Introspection** desteği opak `token` doğrulamasını ve anlık iptal kontrolünü sağlar.
2. **Yerleşik OAuth2 / OIDC Sunucusu**: Doğrudan Webmail (`cmd/webmail`) tarafından sunulur ve Gateway (`cmd/gateway`) üzerinden ana posta adresinde (`https://mail.example.com`) şeffaf biçimde yönlendirilir. `RS256` imzalı JWT `access_token` (`1 saat`) ve döndürmeli opak `refresh_token` (`30 gün`) üretir, kullanıcı onaylarını (`oauth_user_grants`) kalıcı tutar.
3. **Domain Bazında Hibrit Yönlendirme**: Bir domain eşleştirmesinde harici `provider_id` ile birlikte `use_builtin` etkinleştirildiğinde ilgili domain'deki hesaplar hem harici IdP'den hem yerleşik sunucudan alınan `token` ile oturum açabilir.

---

## Desteklenen Protokoller

| Protokol / Yüzey | Mekanizma | Endpoint / Port | Standart |
|---|---|---|---|
| **IMAP** | `AUTH=OAUTHBEARER`, `AUTH=XOAUTH2` (SASL-IR ve challenge-response) | `143` (STARTTLS), `993` (IMAPS) | RFC 7628, XOAUTH2 |
| **POP3** | `OAUTHBEARER`, `XOAUTH2` (TLS üzerinde `CAPA` ile ilân edilir) | `110` (STLS), `995` (POP3S) | RFC 7628, RFC 5034 |
| **SMTP / Submission** | `AUTH OAUTHBEARER`, `AUTH XOAUTH2` (STARTTLS / SMTPS) | `587`, `465`, `25` (yalnız TLS) | RFC 7628, RFC 4954 |
| **ManageSieve** | `OAUTHBEARER`, `XOAUTH2` (TLS / STARTTLS) | `4190` | RFC 5804, RFC 7628 |
| **CalDAV / CardDAV** | `Authorization: Bearer <token>` + `WWW-Authenticate: Bearer` | `/dav/`, `/.well-known/*` | RFC 6750 |
| **JMAP** | `Authorization: Bearer <token>` (`oauth2` capability) | `/jmap/` | RFC 6750, RFC 8620 |
| **EWS** | `Authorization: Bearer <token>` | `/ews/exchange.asmx` | RFC 6750 |
| **Exchange ActiveSync** | `Authorization: Bearer <token>` | `/Microsoft-Server-ActiveSync` | RFC 6750 |
| **MAPI/HTTP ve RPC/HTTP** | `Authorization: Bearer <token>` | `/mapi/`, `/rpc/` | RFC 6750 |
| **Thunderbird Autoconfig** | Domain için OAuth etkinse `<authentication>OAuth2</authentication>` döner | `/.well-known/autoconfig/mail/config-v1.1.xml` | Autoconfig v1.1 |

> **Küme (cluster) uyumluluğu**: Çok pod'lu kurulumlarda Gateway (`cmd/gateway`), `/.well-known/oauth-authorization-server`, `/.well-known/openid-configuration`, `/.well-known/jwks.json` ve `/oauth2/*` yollarını Webmail backend'ine yönlendirir. IMAP ve POP3 proxy servisleri ise doğrulanan OAuth oturumlarını posta kutusunun bulunduğu pod'a parola oturumlarıyla aynı şekilde aktarır.

---

## Yerleşik Authorization Server Endpoint'leri

`cmd/gateway` üzerinden HTTPS ile sunulur (varsayılan `443` / yerel geliştirme `8450`):

| Endpoint | Metot | Amaç | Standart |
|---|---|---|---|
| `/.well-known/oauth-authorization-server` | `GET` | OAuth2 Authorization Server meta verisi | RFC 8414 |
| `/.well-known/openid-configuration` | `GET` | OIDC Provider meta verisi | OpenID Connect Discovery 1.0 |
| `/.well-known/jwks.json` | `GET` | Aktif RS256 doğrulama public key listesi | RFC 7517 |
| `/oauth2/authorize` | `GET` | Authorization Code + PKCE girişi (oturumsuz kullanıcıyı `/login` ekranına yönlendirir) | RFC 6749, RFC 7636 |
| `/oauth2/token` | `POST` | `token` değişimi (`S256` PKCE destekli `authorization_code` ve döndürmeli `refresh_token`) | RFC 6749, RFC 7636 |
| `/oauth2/revoke` | `POST` | Anlık `access_token` / `refresh_token` iptali | RFC 7009 |
| `/oauth2/userinfo` | `GET` | OIDC `sub`, `email`, `email_verified`, `preferred_username` claim'leri | OpenID Connect Core 1.0 |

### Giriş, 2FA ve Onay (Consent) Akışı

Bir posta istemcisi `/oauth2/authorize` adresini açtığında şu adımlar izlenir:

1. hermEX; `client_id`, `redirect_uri`, `response_type=code`, `code_challenge_method=S256` ve istenen `scope` değerlerini (`openid`, `email`, `profile`, `offline_access`, `mail`, `imap`, `pop3`, `smtp`, `sieve`, `dav`, `jmap`, `ews`, `eas`, `mapi`) doğrular.
2. Kullanıcının tamamlanmış bir Webmail oturumu yoksa `/login?next=/oauth/consent?...` ekranına yönlendirilir.
3. **2FA (TOTP / WebAuthn)** veya **zorunlu parola değişikliği (`must_change_password`)** bulunan kullanıcılar, `/oauth/consent` ekranına ulaşmadan önce bu adımları Webmail içinde tamamlar. Açık yönlendirme saldırılarını önlemek için yalnızca iç göreli `next` yolları kabul edilir.
4. Kullanıcı `/oauth/consent` ekranında onay verdiğinde tek kullanımlık kısa ömürlü bir `code` (`5 dakika`) üretilir ve kayıtlı `redirect_uri` adresine dönülür.
5. Bu akıştan veya harici IdP'den alınan geçerli OAuth2 `token` değerleri, hesapta **2FA** etkin olsa dahi IMAP, POP3, SMTP, ManageSieve ve HTTP protokollerinde doğrudan kabul edilir.

---

## Domain Politikaları ve Güvenlik Kontrolleri

### `require_oauth` (Eski İstemci Parolalarını Engelleme)

Her domain eşleştirmesi `require_oauth` bayrağını (`varsayılan: false`) içerir:

- `require_oauth = true` ayarlandığında **IMAP, POP3, SMTP Submission, ManageSieve, DAV, JMAP, EWS, ActiveSync ve MAPI/HTTP** üzerinde parola tabanlı oturumlar (PLAIN, LOGIN, Basic, NTLM ve app password) reddedilir.
- **Webmail** (`/api/v1/auth/login`) ve **Admin Panel** parola + 2FA ile açık kalır; böylece kullanıcılar ve yöneticiler OAuth onay veya kurtarma akışlarından kilitlenmez.
- **Autoconfig** servisi `require_oauth = true` gördüğünde `password-cleartext` seçeneğini kaldırır ve yalnızca `<authentication>OAuth2</authentication>` döner.

### Kimlik ve Güvenlik Korumaları

- **Kullanıcı adı claim eşlemesi**: Harici IdP profillerinde `username_claim` ayarlanır (varsayılan `email`; yedek olarak `upn` ve `preferred_username` kontrol edilir). SASL veya Bearer isteğinde iletilen kullanıcı kimliği ile `token` içinden çözülen posta kutusu sahibi eşleşmezse istek reddedilir.
- **Hesap durumu ve yetkiler**: Devre dışı hesaplar, mevcut olmayan posta kutuları veya `pop3imap`, `smtp`, `dav`, `eas`, `web` izni kapalı kullanıcılar geçerli JWT sunsa bile erişemez.
- **`localStorage` kullanılmaz**: Webmail onay ekranı ve **Ayarlar -> Bağlı Uygulamalar (OAuth2)** bölümü yalnızca `HttpOnly` cookie oturumları ve korumalı API çağrıları (`GET /api/v1/account/oauth-grants`, `DELETE /api/v1/account/oauth-grants/{id}`) kullanır.
- **Yedekleme notu**: İmzalama anahtarları (`RSA 2048` / `4096`) ve `refresh_token` kayıtları `config.json` içindeki `key_secret` değeriyle korunur. Veritabanı yedekleriyle birlikte `config.json` dosyasını da saklayın.

---

## Provider, Binding ve Client Yapılandırması

### Yöntem 1: Admin Web Arayüzü

Admin Panelde **Dizin -> OAuth2 / Modern Auth** (`/admin/ui/oauth`) sayfasını açın:

1. **Provider'lar**: Harici bir IdP (`oidc` veya `oauth2`; `issuer`, isteğe bağlı `jwks_uri`, isteğe bağlı `introspection_url`, `client_id`, `client_secret`, `audience`, `username_claim`) ya da `https://mail.example.com` adresini gösteren `builtin` bir provider oluşturun.
2. **Domain Eşleştirmeleri**: Bir domain'i provider'a bağlayın; `use_builtin`, `require_oauth` ve `enabled` seçeneklerini belirleyin. Domain yöneticileri yalnızca kendi yetkili oldukları domain'leri düzenleyebilir.
3. **Yerleşik Client Uygulamaları**: Masaüstü veya mobil OAuth client kayıtlarını (`client_id`, `name`, `redirect_uris`, izinli `scopes`, `is_public`, `enabled`) tanımlayın.

### Yöntem 2: CLI (`hermex-admin`)

14 OAuth2 yönetim alt komutu SSH üzerinden web arayüzüyle birebir çalışır:

```bash
# Provider yönetimi
hermex-admin list-oauth-providers
hermex-admin create-oauth-provider --name="Keycloak Corp" --type=oidc \
  --issuer=https://sso.example.com/realms/mail --scopes="openid email profile" \
  --username-claim=email --enabled=on
hermex-admin update-oauth-provider 1 --audience=mail.example.com
hermex-admin delete-oauth-provider 1

# Domain eşleştirmeleri
hermex-admin list-oauth-bindings [example.com]
hermex-admin bind-oauth-domain 1 example.com --use-builtin=on --require-oauth=off --enabled=on
hermex-admin update-oauth-binding 1 --require-oauth=on
hermex-admin delete-oauth-binding 1

# Yerleşik PKCE / gizli client kayıtları
hermex-admin list-oauth-clients
hermex-admin create-oauth-client thunderbird "Mozilla Thunderbird" \
  --redirect-uris="http://localhost https://localhost" \
  --scopes="openid email profile offline_access mail imap pop3 smtp" \
  --public=on --enabled=on
hermex-admin update-oauth-client 1 --enabled=on
hermex-admin delete-oauth-client 1

# Kullanıcı izinlerini görüntüleme ve iptal
hermex-admin list-oauth-grants alice@example.com
hermex-admin revoke-oauth-grant alice@example.com 12
```

### Yöntem 3: MCP Araçları

Admin MCP (`/admin/mcp`) üzerinden bağlanan otomasyon istemcileri aynı 14 aracı RBAC yetkilerine uyumlu biçimde kullanır:

- **Sistem Okuma/Yazma**: `list_oauth_providers`, `create_oauth_provider`, `update_oauth_provider`, `delete_oauth_provider`, `list_oauth_clients`, `create_oauth_client`, `update_oauth_client`, `delete_oauth_client`
- **Domain Okuma/Yazma**: `list_oauth_bindings`, `bind_oauth_domain`, `update_oauth_binding`, `delete_oauth_binding`, `list_oauth_grants`, `revoke_oauth_grant`

---

## Posta İstemcisi Kurulumu

### Mozilla Thunderbird (Yerleşik Sunucu)

1. Domain eşleştirmesinde `use_builtin = on` olduğundan emin olun ve **Yerleşik OAuth Client'ları** altında `http://localhost` (veya istemci callback URL'si) ile public bir client oluşturun.
2. Thunderbird üzerinde hesabı ekleyin. `autoconfig.<domain>` kaydı Gateway sunucunuza bakıyorsa Thunderbird **OAuth2** ayarını otomatik algılar.
3. Gerekirse **IMAP** (`993`, SSL/TLS) ve **SMTP** (`465` SSL/TLS veya `587` STARTTLS) için kimlik doğrulama yöntemini **OAuth2** seçin, açılan Webmail onay penceresinde giriş + 2FA adımlarını tamamlayıp izin verin.
4. Kullanıcılar **Webmail -> Ayarlar -> Bağlı Uygulamalar** bölümünden client adını, scope listesini ve son kullanım zamanını görebilir, diledikleri zaman erişimi iptal edebilir.

---

## Doğrulama

OAuth2/OIDC discovery ve JWKS çıktılarını doğrudan `curl` ile denetleyebilir, ayrıca kalıcı canlı E2E test paketini (`scripts/e2e/oauth2_test.py`) çalıştırabilirsiniz:

```bash
# Discovery ve JWKS meta verilerini denetle
curl -s https://mail.example.com/.well-known/oauth-authorization-server | jq .
curl -s https://mail.example.com/.well-known/jwks.json | jq .

# Thunderbird Autoconfig XML çıktısını denetle
curl -s "https://mail.example.com/.well-known/autoconfig/mail/config-v1.1.xml?emailaddress=alice@example.com"
```
