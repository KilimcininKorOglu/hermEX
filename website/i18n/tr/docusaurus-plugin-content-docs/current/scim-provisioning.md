---
title: SCIM 2.0 Sağlama
description: Entra ID, Okta, OneLogin ve RFC 7643/7644 istemcileri için gerçek zamanlı kullanıcı ve grup yaşam döngüsü yönetimi.
---

# SCIM 2.0 Sağlama (RFC 7643 / 7644)

hermEX, `/scim/v2` altında RFC 7643 ve RFC 7644 uyumlu bir SCIM 2.0 sunucusu sunar. Microsoft Entra ID, Okta, OneLogin, Authentik ve JumpCloud gibi bulut kimlik sağlayıcıları LDAP/AD portu açmadan HTTPS üzerinden kullanıcı ve dağıtım listesi yaşam döngüsünü gerçek zamanlı yönetebilir.

## Endpoint'ler

Aynı `/scim/v2` API'si hem mail adresinden hem admin adresinden erişilebilir:

- Mail FQDN: `https://mail.example.com/scim/v2` (`hermex-gateway` yalnızca `/scim/v2/` yolunu `hermex-admin` servisine yönlendirir)
- Admin adresi: `https://admin.example.com/scim/v2`

| Metot | Yol | Amaç |
|---|---|---|
| `GET` | `/scim/v2/ServiceProviderConfig` | RFC 7643 yetenekleri (`patch`, `filter`, `sort`, `etag`, `changePassword`) |
| `GET` | `/scim/v2/ResourceTypes` | `User` ve `Group` kaynak tanımları (`filter` gönderilirse `403` döner) |
| `GET` | `/scim/v2/Schemas` | `User`, `EnterpriseUser` ve `Group` şemaları |
| `GET` | `/scim/v2/Users` | Kullanıcı listeleme ve filtreleme (`startIndex`, `count` maks `200`, `sortBy`, `sortOrder`, `attributes`, `excludedAttributes`) |
| `POST` | `/scim/v2/Users` | Yeni posta kutusu oluşturma ve domain `create_defaults` ayarlarını uygulama |
| `POST` | `/scim/v2/Users/.search` | JSON `SearchRequest` ile kullanıcı arama |
| `GET` / `PUT` / `PATCH` / `DELETE` | `/scim/v2/Users/{id}` | Okuma, değiştirme, atomik PATCH veya askıya alma/silme (`ETag`, `If-None-Match`, `If-Match`) |
| `GET` | `/scim/v2/Groups` | Dağıtım listesi gruplarını listeleme ve filtreleme |
| `POST` | `/scim/v2/Groups` | Normal dağıtım listesi oluşturma ve üye eşitleme |
| `POST` | `/scim/v2/Groups/.search` | JSON `SearchRequest` ile grup arama |
| `GET` / `PUT` / `PATCH` / `DELETE` | `/scim/v2/Groups/{id}` | Grup okuma, değiştirme, `add`/`replace`/`remove` PATCH veya silme |
| `POST` | `/scim/v2/.search` | Kullanıcı ve grup ortak araması |

## Kimlik Doğrulama ve Kapsam

Tüm SCIM istekleri `Authorization: Bearer hxscim_...` başlığı ister. Token'lar SHA-256 hash olarak saklanır ve yalnızca oluşturulduklarında bir kez gösterilir.

- **Kapsam:** `domain` (tek alan adı), `org` (bir kuruluşa bağlı alan adları) veya `system` (tüm alan adları).
- **Silme modu:** `suspend` (varsayılan) hesabı askıya alır, aktif oturumları kapatır ve posta kutusunu korur; `hard_delete` maildir dosyalarını koruyarak kullanıcı kaydını siler ve aktif litigation hold varsa `409 Conflict` döner.
- **LDAP izolasyonu:** SCIM eşlemeleri `scim_user_links` ve `scim_group_links` tablolarında tutulur; `users.externid` ve `mlists.externid` sütunlarına dokunulmaz.

## Alan ve Grup Eşleme

| SCIM Alanı | hermEX Karşılığı |
|---|---|
| `userName` | Birincil e-posta girişi (`users.username`) |
| `displayName`, `name.givenName`, `name.familyName`, `name.honorificPrefix`, `nickName`, `title` | MAPI dizin özellikleri (`user_properties`) |
| `urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:organization` / `department` | `PrCompanyName` / `PrDepartmentName` |
| `phoneNumbers` (`work`, `mobile`, `home`) | İş, cep ve ev telefonu alanları |
| `emails` (kapsam içindeki ikincil adresler) | Hesap alias'ları |
| `active` | `UserStatusActive` / `UserStatusSuspended` (verilmezse `true`; `false` olduğunda oturumlar anında kapatılır) |
| `password` | Oluşturmada isteğe bağlı; verilmezse SSO uyumlu olacak şekilde `must_change_password=false` ile 128 karakterlik rastgele parola üretilir |
| Grup `displayName` | E-posta biçimindeyse kapsam içinde doğrudan kullanılır; düz ad ise (örn. `Engineering`) token'ın `default_domain` değeriyle güvenli ASCII liste adresi üretilir (`engineering@example.com`) |

## Yönetim (UI, CLI, MCP)

- **Admin Panel:** **Dizin -> SCIM 2.0 Sağlama** (`/admin/ui/scim`) sayfasından token oluşturma, etkinleştirme/devre dışı bırakma ve iptal işlemleri yapılır.
- **CLI:**
  ```sh
  hermex-admin -config /etc/hermex/config.json create-scim-token "Entra ID" --scope=domain --domain=example.com --default-domain=example.com --delete-mode=suspend --expires-days=365
  hermex-admin -config /etc/hermex/config.json list-scim-tokens
  hermex-admin -config /etc/hermex/config.json set-scim-token-status <id> disabled
  hermex-admin -config /etc/hermex/config.json revoke-scim-token <id>
  ```
- **MCP:** `list_scim_tokens`, `create_scim_token`, `set_scim_token_status` ve `revoke_scim_token`.
