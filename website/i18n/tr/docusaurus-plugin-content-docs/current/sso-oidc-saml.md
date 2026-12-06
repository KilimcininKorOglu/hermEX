---
id: sso-oidc-saml
title: Web SSO (OIDC, OAuth2 ve SAML 2.0)
sidebar_label: Web SSO (OIDC & SAML)
sidebar_position: 10
description: hermEX Webmail ve Admin Panel için Keycloak, Microsoft Entra ID ve Authentik ile kurumsal Single Sign-On (OIDC, OAuth2, SAML 2.0), metadata aktarımı, Single Logout ve break-glass kurtarma yapılandırması.
keywords: [hermEX SSO, OIDC, SAML 2.0, Keycloak, Microsoft Entra ID, Authentik, Webmail SSO, Admin SSO, Single Logout, PKCE]
---

# Web SSO (OIDC, OAuth2 ve SAML 2.0)

hermEX, hem **Webmail** hem de **Admin Panel** için yerleşik **OpenID Connect (OIDC)**, **OAuth 2.0** ve **SAML 2.0** tabanlı kurumsal **Single Sign-On (SSO)** desteği sunar. MariaDB üzerinde tutulan merkezi sağlayıcı kayıtları (`sso_providers`) ve alan adı eşleştirmeleri (`sso_domain_bindings`), herhangi bir daemon yeniden başlatması gerekmeden tüm pod'lar arasında dinamik olarak uygulanır.

IMAP, POP3, SMTP, ActiveSync, EWS, DAV ve MAPI/HTTP istemci bağlantılarında (`XOAUTH2`, `OAUTHBEARER`, HTTP Bearer) modern kimlik doğrulama için [OAuth2, OIDC ve SASL Modern Auth](./oauth2-modern-auth.md) rehberine bakın.

---

## Mimari ve Portal İzolasyonu

| Portal / Bileşen | Davranış | Endpoint'ler (`<slug>` = sağlayıcı slug değeri) |
|---|---|---|
| **Webmail SPA** | `/login` ekranında etkin SSO butonları; `?email=` ile alan adı eşleştirme ipucu | Başlatma: `/api/v1/auth/sso/<slug>/login`<br/>OIDC Callback: `/api/v1/auth/sso/<slug>/callback`<br/>SAML ACS: `/api/v1/auth/sso/<slug>/acs`<br/>SAML SP Metadata: `/api/v1/auth/sso/<slug>/metadata`<br/>SAML SLO: `/api/v1/auth/sso/<slug>/slo` |
| **Admin Panel** | Ayrı `admin_enabled` anahtarı; yalnızca mevcut hermEX Admin/RBAC rollerini kabul eder (fail-closed) | Başlatma: `/admin/sso/auth/<slug>/login`<br/>OIDC Callback: `/admin/sso/auth/<slug>/callback`<br/>SAML ACS: `/admin/sso/auth/<slug>/acs`<br/>SAML SP Metadata: `/admin/sso/auth/<slug>/metadata`<br/>SAML SLO: `/admin/sso/auth/<slug>/slo` |
| **Hesap Eşleme** | Yalnızca mevcut ve etkin hesaplarla (birincil adres, altname veya aktif alias) eşleşir | Hesap yoksa veya askıdaysa reddedilir (otomatik JIT kullanıcı üretilmez) |
| **Çoklu Pod Yönetimi** | Tek kullanımlık state, replay koruması ve SSO oturumları MariaDB (`sso_auth_states`, `sso_assertion_replays`, `sso_sessions`) üzerinde tutulur | Sticky session gerekmeden tüm gateway ve backend pod'larında çalışır |

---

## Portal ve Güvenlik Kontrolleri

- **Portal Ayrımı (`webmail_enabled`, `admin_enabled`)**: Her SSO sağlayıcısı Webmail, Admin Panel veya her ikisi için ayrı ayrı açılıp kapatılabilir.
- **Fail-Closed Admin Yetkilendirmesi**: `admin_enabled` açık olsa bile normal posta kutusu kullanıcıları Admin Panel'e giremez. Harici IdP doğrulaması tamamlandıktan sonra `hermex-admin` veritabanındaki gerçek Admin/RBAC yetkilerini kontrol eder ve yetkisiz kullanıcıyı çerez vermeden reddeder.
- **Yerel 2FA Zorunluluğu (`enforce_local_2fa`)**: Varsayılan olarak başarılı SSO girişinden sonra ikinci bir yerel doğrulama istenmez. Yüksek güvenlik gerektiren profillerde `enforce_local_2fa` etkinleştirilerek hermEX içindeki TOTP veya passkey adımının da tamamlanması zorunlu tutulabilir.
- **Alan Adı Bazlı SSO Zorunluluğu (`enforce_sso`)**: Bir alan adı `sso_domain_bindings` üzerinden bağlandığında ve `enforce_sso` açıldığında, o alan adındaki hesapların Webmail parola girişi (`POST /api/v1/auth/login`) HTTP `403` ile kapatılır; kullanıcı doğrudan SSO akışına yönlendirilir.
- **Parola Girişini Gizleme (`disable_password_login`) ve Break-Glass**: İlgili portalda parola giriş formunu gizler. Harici IdP erişilemez olursa yöneticiler **`/admin/ui/login?local=1`** adresi veya `hermex-admin` CLI üzerinden acil yerel giriş yapabilir.
- **Single Logout (SLO)**: Çıkış sırasında OIDC `end_session_endpoint` (`id_token_hint`) veya imzalı HTTP-Redirect SAML `LogoutRequest` başlatılır. IdP tarafından gönderilen imzalı `LogoutRequest` çağrıları `sso_sessions` kayıtlarını sonlandırır ve tarayıcı oturum cookie'lerini temizler.
- **Protokol Güvenliği**: OIDC PKCE (`S256`), tek kullanımlık `state` + `nonce`, JWKS RSA/ECDSA imza doğrulaması, `userinfo` `sub` karşılaştırması, SSRF özel IP/DNS-rebinding engeli, SAML XML içinde `<!DOCTYPE>`/`<!ENTITY>` reddi, tekrar eden `ID` ve XML Signature Wrapping (XSW) koruması, RSA-SHA256 Exclusive C14N imza kontrolü, `Recipient`/`Audience`/`InResponseTo`/zaman sınırı doğrulaması, tek kullanımlık assertion replay koruması ve `EncryptedAssertion` (`RSA-OAEP` SHA-1/SHA-256/SHA-512 + AES-GCM/AES-CBC) desteği içerir. `client_secret` ve SAML SP private key alanları veritabanında AES-GCM (`key_secret`) ile şifrelenerek saklanır.

---

## Adım Adım Sağlayıcı Yapılandırma Örnekleri

Aşağıdaki örneklerde `mail.example.com` yerine Webmail adresinizi, `admin.example.com` yerine Admin Panel adresinizi yazın. Her sağlayıcı için küçük harfli benzersiz bir `slug` belirleyin (`keycloak`, `entra`, `authentik` gibi).

### Seçenek 1: Keycloak (OIDC)

1. Keycloak yönetim panelinde ilgili realm altında **Clients -> Create client** sayfasını açın.
2. **Client type** alanını `OpenID Connect`, **Client ID** alanını `hermex-web` yapın.
3. **Client authentication** seçeneğini `On` yapın ve **Standard flow** kutusunu işaretli bırakın.
4. **Valid redirect URIs** listesine ekleyin:
   - `https://mail.example.com/api/v1/auth/sso/keycloak/callback`
   - `https://admin.example.com/admin/sso/auth/keycloak/callback`
5. **Valid post logout redirect URIs** listesine ekleyin:
   - `https://mail.example.com/login`
   - `https://admin.example.com/admin/ui/login`
6. **Credentials** sekmesinden **Client secret** değerini kopyalayın.
7. Sağlayıcıyı **Admin Panel -> Web SSO (OIDC / SAML)** sayfasından veya CLI ile oluşturun:

```bash
hermex-admin -config /etc/hermex/config.json create-sso-provider \
  --slug=keycloak \
  --name="Keycloak SSO" \
  --type=oidc \
  --issuer=https://sso.example.com/realms/corp \
  --client-id=hermex-web \
  --client-secret=KEYCLOAK_CLIENT_SECRET \
  --scopes="openid email profile" \
  --email-claim=email \
  --webmail=on \
  --admin=on \
  --enabled=on
```

8. (İsteğe bağlı) `example.com` alan adını Keycloak sağlayıcısına bağlayıp yalnızca SSO ile Webmail girişini zorunlu kılın:

```bash
hermex-admin -config /etc/hermex/config.json bind-sso-domain 1 example.com --enforce-sso=on --enabled=on
```

---

### Seçenek 2: Keycloak (SAML 2.0)

1. hermEX üzerinde SAML 2.0 sağlayıcısını Keycloak IdP metadata URL (veya `--sso-url=...`) ile oluşturun; böylece SP X.509 sertifikası ve private key otomatik üretilir:

```bash
hermex-admin -config /etc/hermex/config.json create-sso-provider \
  --slug=keycloak-saml \
  --name="Keycloak SAML" \
  --type=saml2 \
  --metadata-url=https://sso.example.com/realms/corp/protocol/saml/descriptor \
  --email-attr=email \
  --webmail=on \
  --admin=on \
  --sign-requests=on \
  --want-assertions-signed=on \
  --enabled=on
```

2. Keycloak IdP metadata XML URL adresini doğrudan içeri aktarın (`https://sso.example.com/realms/corp/protocol/saml/descriptor`):

```bash
hermex-admin -config /etc/hermex/config.json import-sso-metadata 1 \
  --url=https://sso.example.com/realms/corp/protocol/saml/descriptor
```

3. Keycloak **Clients -> Create client** altında **Client type** olarak `SAML` seçin (veya **Import client** bölümüne hermEX Webmail SP Metadata URL `https://mail.example.com/api/v1/auth/sso/keycloak-saml/metadata` adresini verin).
4. Keycloak istemci ayarlarında şu alanları yapılandırın:
   - **Client ID**: `https://mail.example.com/api/v1/auth/sso/keycloak-saml/metadata`
   - **Valid redirect URIs / Assertion Consumer Service POST Binding URL**:
     - `https://mail.example.com/api/v1/auth/sso/keycloak-saml/acs`
     - `https://admin.example.com/admin/sso/auth/keycloak-saml/acs`
   - **Logout Service URL**:
     - `https://mail.example.com/api/v1/auth/sso/keycloak-saml/slo`
     - `https://admin.example.com/admin/sso/auth/keycloak-saml/slo`
   - **Sign assertions** seçeneğini `On` yapın. İstek imzası doğrulaması (`Client signature required`) açıksa hermEX sağlayıcı detay sayfasındaki **hermEX SP Certificate (PEM)** değerini Keycloak **Keys** altına ekleyin.
5. **Client scopes** altında `email` user property değerini `email` SAML attribute'una eşleyin (veya `NameID format` = `emailAddress` kullanın). Admin Panel farklı bir SP Entity ID (`https://admin.example.com/admin/sso/auth/<slug>/metadata`) kullandığı için katı tek-EntityID isteyen IdP'lerde Admin Portal için ayrı bir slug (`corp-saml-admin`) tanımlayın.

---

### Seçenek 3: Microsoft Entra ID (OIDC)

1. **Microsoft Entra Admin Center -> Identity -> Applications -> App registrations -> New registration** ekranını açın:
   - **Name**: `hermEX Webmail`
   - **Supported account types**: Single tenant
   - **Redirect URI** (Web):
     - `https://mail.example.com/api/v1/auth/sso/entra/callback`
     - İkinci Web URI: `https://admin.example.com/admin/sso/auth/entra/callback`
2. **Certificates & secrets -> New client secret** altından secret **Value** değerini kopyalayın.
3. **Token configuration -> Add optional claim -> ID** menüsünden `email` (veya `preferred_username`) claim'ini etkinleştirin.
4. hermEX üzerinde sağlayıcıyı oluşturun (`<TENANT_ID>` ve `<CLIENT_ID>` yerine kendi değerlerinizi yazın):

```bash
hermex-admin -config /etc/hermex/config.json create-sso-provider \
  --slug=entra \
  --name="Microsoft Entra ID" \
  --type=oidc \
  --issuer=https://login.microsoftonline.com/<TENANT_ID>/v2.0 \
  --client-id=<CLIENT_ID> \
  --client-secret=<ENTRA_CLIENT_SECRET> \
  --scopes="openid email profile" \
  --email-claim=email \
  --webmail=on \
  --admin=on \
  --enabled=on
```

---

### Seçenek 4: Microsoft Entra ID (SAML 2.0)

1. **Microsoft Entra ID -> Enterprise applications -> New application -> Create your own application** üzerinden galeri dışı uygulama oluşturun.
2. **Single sign-on -> SAML -> Basic SAML Configuration** alanlarını doldurun:
   - **Identifier (Entity ID)**: `https://mail.example.com/api/v1/auth/sso/entra-saml/metadata`
   - **Reply URL (ACS URL)**: `https://mail.example.com/api/v1/auth/sso/entra-saml/acs`
   - **Logout URL**: `https://mail.example.com/api/v1/auth/sso/entra-saml/slo`
3. **Attributes & Claims** altında birincil e-posta claim URI değerini doğrulayın (varsayılan `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress`).
4. **SAML Certificates** bölümünden **App Federation Metadata Url** adresini kopyalayın.
5. Sağlayıcıyı Entra App Federation Metadata URL ile oluşturup metadata XML'ini otomatik içe aktarın:

```bash
hermex-admin -config /etc/hermex/config.json create-sso-provider \
  --slug=entra-saml \
  --name="Microsoft Entra SAML" \
  --type=saml2 \
  --metadata-url="https://login.microsoftonline.com/<TENANT_ID>/federationmetadata/2007-06/federationmetadata.xml?appid=<APP_ID>" \
  --email-attr="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress" \
  --webmail=on \
  --admin=off \
  --sign-requests=off \
  --want-assertions-signed=on \
  --enabled=on

hermex-admin -config /etc/hermex/config.json import-sso-metadata 1 \
  --url="https://login.microsoftonline.com/<TENANT_ID>/federationmetadata/2007-06/federationmetadata.xml?appid=<APP_ID>"
```

Admin Panel için Entra SAML kullanacaksanız `https://admin.example.com/admin/sso/auth/<admin-slug>/metadata`, `.../acs` ve `.../slo` URL'leriyle ikinci bir Enterprise Application tanımlayın.

---

### Seçenek 5: Authentik (OIDC ve SAML 2.0)

#### Authentik OIDC

1. Authentik Admin -> **Applications -> Providers -> Create -> OAuth2/OpenID Provider**:
   - **Client type**: `Confidential`
   - **Redirect URIs/Origins (RegEx)**:
     - `https://mail.example.com/api/v1/auth/sso/authentik/callback`
     - `https://admin.example.com/admin/sso/auth/authentik/callback`
   - **Scopes**: `openid`, `email`, `profile`
2. Sağlayıcıyı bir Application (`hermex`) ile eşleyin; **Issuer URL** (`https://auth.example.com/application/o/hermex/`), **Client ID** ve **Client Secret** bilgilerini alın.
3. hermEX üzerinde kaydedin:

```bash
hermex-admin -config /etc/hermex/config.json create-sso-provider \
  --slug=authentik \
  --name="Authentik" \
  --type=oidc \
  --issuer=https://auth.example.com/application/o/hermex/ \
  --client-id=<AUTHENTIK_CLIENT_ID> \
  --client-secret=<AUTHENTIK_CLIENT_SECRET> \
  --scopes="openid email profile" \
  --email-claim=email \
  --webmail=on \
  --admin=on \
  --enabled=on
```

#### Authentik SAML 2.0

1. hermEX üzerinde `saml2` sağlayıcı oluşturun (`--slug=authentik-saml`, `--email-attr=http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress`).
2. Authentik Admin -> **Applications -> Providers -> Create -> SAML Provider**:
   - **ACS URL**: `https://mail.example.com/api/v1/auth/sso/authentik-saml/acs`
   - **Issuer / Entity ID**: `https://auth.example.com`
   - **Service Provider Binding**: `Post`
   - **Audience**: `https://mail.example.com/api/v1/auth/sso/authentik-saml/metadata`
   - **Signing Certificate**: Authentik imza sertifikanızı seçin
3. İstek doğrulaması için isterseniz hermEX **SP Certificate (PEM)** sertifikasını Authentik'e yükleyin (`--sign-requests=on`).
4. Authentik SAML Provider **Download Metadata** URL adresini kullanarak `hermex-admin ... import-sso-metadata <id> --url=<METADATA_URL>` komutunu çalıştırın.

---

## Anahtar Yönetimi, CLI ve MCP Referansı

### SAML SP Sertifika Rotasyonu

hermEX SAML SP sertifikasını ve private key çiftini yenilemek için Admin Panel'den **Rotate SAML SP keypair** butonunu veya CLI komutunu çalıştırın; ardından `/api/v1/auth/sso/<slug>/metadata` (veya `/admin/sso/auth/<slug>/metadata`) URL'sini IdP tarafında yenileyin:

```bash
hermex-admin -config /etc/hermex/config.json rotate-sso-sp-key 1
```

### CLI Komutları (`hermex-admin`)

| Komut | Açıklama |
|---|---|
| `list-sso-providers` | Tanımlı Web SSO sağlayıcılarını listeler |
| `create-sso-provider [options]...` | Yeni OIDC, OAuth 2.0 veya SAML 2.0 sağlayıcısı oluşturur |
| `update-sso-provider <id> [options]...` | Sağlayıcı endpoint, sertifika ve portal seçeneklerini günceller |
| `delete-sso-provider <id>` | Sağlayıcıyı ve bağlı alan adı eşleşmelerini siler |
| `import-sso-metadata <id> --url=<url> \| --file=<xml>` | SAML IdP Entity ID, SSO/SLO URL ve imza sertifikalarını içe aktarır |
| `rotate-sso-sp-key <id>` | Yeni RSA 2048 SAML SP sertifikası ve private key üretir |
| `list-sso-bindings [domain]` | Alan adı SSO eşleşmelerini listeler |
| `bind-sso-domain <provider-id> <domain> [options]...` | Alan adını SSO sağlayıcısına bağlar (`--enforce-sso=on\|off`) |
| `update-sso-binding <binding-id> [options]...` | Alan adı eşleşmesinin `enforce_sso`, sağlayıcı veya `enabled` durumunu günceller |
| `delete-sso-binding <binding-id>` | Alan adı SSO eşleşmesini kaldırır |

### MCP Araçları

Tüm CLI işlemleri Admin MCP sunucusunda (`/admin/mcp`) 1:1 karşılığa sahiptir:

- `list_sso_providers`, `create_sso_provider`, `update_sso_provider`, `delete_sso_provider`
- `import_sso_metadata`, `rotate_sso_sp_key`
- `list_sso_bindings`, `bind_sso_domain`, `update_sso_binding`, `delete_sso_binding`

---

## Acil Durum Kurtarma (Break-Glass Admin Girişi)

`disable_password_login` açıkken harici kimlik sağlayıcıya ulaşılamazsa yöneticiler veritabanına müdahale etmeden oturum açabilir:

1. Tarayıcıdan doğrudan **`https://admin.example.com/admin/ui/login?local=1`** adresini açın.
2. Yerel hermEX Sistem Yöneticisi e-posta ve parolasıyla (ve varsa donanım Passkey / TOTP ile) giriş yapın.
3. Sağlayıcıda `disable_password_login` veya `admin_enabled` bayrağını geçici olarak kapatın ya da SSH üzerinden `hermex-admin -config /etc/hermex/config.json update-sso-provider <id> --disable-password-login=off` çalıştırın.
