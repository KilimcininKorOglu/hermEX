---
id: oauth2-modern-auth
title: OAuth2, OIDC & SASL Modern Auth
sidebar_label: OAuth2 & Modern Auth
sidebar_position: 9
description: Configure hybrid external IdP JWT/JWKS validation or built-in OAuth2/OIDC PKCE authorization with SASL OAUTHBEARER, XOAUTH2, and HTTP Bearer across hermEX protocols.
keywords: [hermEX OAuth2, OIDC, OAUTHBEARER, XOAUTH2, Modern Auth, PKCE S256, JWKS, Thunderbird Autoconfig, RFC 7628, RFC 8414]
---

# OAuth2, OIDC & SASL Modern Auth

hermEX supports standards-based **Modern Authentication (OAuth2 / OpenID Connect)** across every mail and Exchange-compatible protocol. Administrators can connect an **external Identity Provider (IdP)** such as Microsoft Entra ID, Keycloak, Okta, or Authentik, use the **built-in OAuth2/OIDC Authorization Server** with Authorization Code + PKCE (`S256`), or enable **both in hybrid mode** per domain.

---

## Architecture & Hybrid Mode

Every domain holds an independent binding in MariaDB (`oauth_domain_bindings`) referencing a reusable provider profile (`oauth_providers`):

1. **External IdP Validation**: Incoming access tokens are verified in-memory against cached JWKS keys (`RS256`, `ES256`, `PS256`) fetched via OIDC Discovery or explicit `jwks_uri`. Optional **RFC 7662 Token Introspection** supports opaque access tokens or real-time revocation checks.
2. **Built-in OAuth2 / OIDC Server**: Served directly by Webmail (`cmd/webmail`) and proxied transparently by Gateway (`cmd/gateway`) on the mail hostname (`https://mail.example.com`). Issues RS256 signed JWT access tokens (`1 hour`), rotates opaque refresh tokens (`30 days`) encrypted at rest, and persists active user grants (`oauth_user_grants`) for immediate revocation.
3. **Hybrid Per-Domain Routing**: Enabling `use_builtin` alongside an external `provider_id` accepts tokens from either the external IdP or the built-in server for mailboxes in that domain.

---

## Supported Protocols

| Protocol / Surface | Mechanism | Endpoints / Ports | Standard Reference |
|---|---|---|---|
| **IMAP** | `AUTH=OAUTHBEARER`, `AUTH=XOAUTH2` (SASL-IR & challenge-response) | `143` (STARTTLS), `993` (IMAPS) | RFC 7628, XOAUTH2 |
| **POP3** | `OAUTHBEARER`, `XOAUTH2` (`CAPA` advertised over TLS) | `110` (STLS), `995` (POP3S) | RFC 7628, RFC 5034 |
| **SMTP / Submission** | `AUTH OAUTHBEARER`, `AUTH XOAUTH2` (STARTTLS / SMTPS) | `587`, `465`, `25` (TLS only) | RFC 7628, RFC 4954 |
| **ManageSieve** | `OAUTHBEARER`, `XOAUTH2` (TLS / STARTTLS) | `4190` | RFC 5804, RFC 7628 |
| **CalDAV / CardDAV** | `Authorization: Bearer <token>` + `WWW-Authenticate: Bearer` | `/dav/`, `/.well-known/*` | RFC 6750 |
| **JMAP** | `Authorization: Bearer <token>` (`oauth2` capability) | `/jmap/` | RFC 6750, RFC 8620 |
| **EWS** | `Authorization: Bearer <token>` | `/ews/exchange.asmx` | RFC 6750 |
| **Exchange ActiveSync** | `Authorization: Bearer <token>` | `/Microsoft-Server-ActiveSync` | RFC 6750 |
| **MAPI/HTTP & RPC/HTTP** | `Authorization: Bearer <token>` | `/mapi/`, `/rpc/` | RFC 6750 |
| **Thunderbird Autoconfig** | Emits `<authentication>OAuth2</authentication>` when OAuth is bound | `/.well-known/autoconfig/mail/config-v1.1.xml` | Autoconfig v1.1 |

> **Cluster awareness**: When Gateway (`cmd/gateway`) routes OAuth2/OIDC discovery or `/oauth2/*` traffic in multi-pod deployments, it forwards all `/.well-known/oauth-authorization-server`, `/.well-known/openid-configuration`, `/.well-known/jwks.json`, and `/oauth2/*` paths to the Webmail backend. SASL IMAP/POP3 backends forward valid OAuth principals across pod home assignments identically to password logins.

---

## Built-in Authorization Server Endpoints

Exposed over HTTPS through `cmd/gateway` (default port `443` / local dev `8450`):

| Endpoint | Method | Purpose | Specification |
|---|---|---|---|
| `/.well-known/oauth-authorization-server` | `GET` | OAuth2 Authorization Server Metadata | RFC 8414 |
| `/.well-known/openid-configuration` | `GET` | OIDC Provider Metadata | OpenID Connect Discovery 1.0 |
| `/.well-known/jwks.json` | `GET` | Active RS256 signing public keys | RFC 7517 |
| `/oauth2/authorize` | `GET` | Authorization Code + PKCE entry (redirects unauthenticated users to `/login`) | RFC 6749, RFC 7636 |
| `/oauth2/token` | `POST` | Token exchange (`authorization_code` with `S256` PKCE, rotating `refresh_token`) | RFC 6749, RFC 7636 |
| `/oauth2/revoke` | `POST` | Immediate access/refresh token revocation | RFC 7009 |
| `/oauth2/userinfo` | `GET` | OIDC `sub`, `email`, `email_verified`, `preferred_username` claims | OpenID Connect Core 1.0 |

### Login, 2FA, and Consent Sequence

When a mail client (such as Thunderbird or a mobile OAuth2 app) opens `/oauth2/authorize`:

1. hermEX validates `client_id`, `redirect_uri`, `response_type=code`, `code_challenge_method=S256`, and requested scopes (`openid`, `email`, `profile`, `offline_access`, `mail`, `imap`, `pop3`, `smtp`, `sieve`, `dav`, `jmap`, `ews`, `eas`, `mapi`).
2. If the user does not have a complete Webmail session, hermEX redirects to `/login?next=/oauth/consent?...`.
3. Users with **2FA (TOTP / WebAuthn)** or **forced password change (`must_change_password`)** complete those challenges in Webmail before reaching `/oauth/consent`. Only internal relative `next` paths are accepted to prevent open redirects.
4. Once approved on `/oauth/consent`, hermEX issues a single-use short-lived authorization code (`5 minutes`) and redirects to the registered client callback.
5. Valid OAuth2 tokens issued via this flow (or an external IdP) work on IMAP, POP3, SMTP, ManageSieve, and HTTP protocols even when **2FA** is enabled on the account.

---

## Domain Policies & Security Controls

### `require_oauth` (Block Legacy Client Passwords)

Each domain binding has a `require_oauth` flag (`default: false`):

- When `require_oauth = true`, **password-based client authentication** (PLAIN, LOGIN, Basic, NTLM, and app passwords) is rejected on **IMAP, POP3, SMTP Submission, ManageSieve, DAV, JMAP, EWS, ActiveSync, and MAPI/HTTP**.
- **Webmail** (`/api/v1/auth/login`) and the **Admin Panel** remain accessible with password + 2FA so administrators and end users are never locked out of consent or recovery workflows.
- When **Autoconfig** sees `require_oauth = true`, it omits `password-cleartext` and advertises `<authentication>OAuth2</authentication>` exclusively.

### Identity & Safety Guards

- **Username claim matching**: For external IdPs, configure `username_claim` (defaults to `email`, falling back to `upn` / `preferred_username`). SASL/Bearer requests where the authenticated mailbox identity differs from the token's resolved mailbox owner are denied.
- **Account status & permissions**: Disabled accounts, non-existent mailboxes, or users whose account flags disable `pop3imap`, `smtp`, `dav`, `eas`, or `web` are still rejected even with a valid JWT.
- **No `localStorage` tokens**: Webmail consent and **Settings -> Connected Apps (OAuth2)** use strictly `HttpOnly` session cookies and authenticated API calls (`GET /api/v1/account/oauth-grants`, `DELETE /api/v1/account/oauth-grants/{id}`).
- **Backup reminder**: Signing keys (`RSA 2048` / `4096`) and refresh token records are protected using `key_secret` from `config.json`. Keep `config.json` backed up alongside database dumps.

---

## Configuring Providers, Bindings & Clients

### Option 1: Admin Web UI

Open the Admin Panel and navigate to **Directory -> OAuth2 / Modern Auth** (`/admin/ui/oauth`):

1. **Providers**: Create an external provider (`oidc` or `oauth2` with `issuer`, optional `jwks_uri`, optional `introspection_url`, `client_id`, `client_secret`, `audience`, `username_claim`) or a `builtin` provider pointing to `https://mail.example.com`.
2. **Domain Bindings**: Bind a domain to a provider, toggle `use_builtin`, `require_oauth`, and `enabled`. Domain administrators can manage bindings only for domains within their scope.
3. **Built-in Clients**: Register desktop/mobile OAuth clients (`client_id`, `name`, `redirect_uris`, allowed `scopes`, `is_public`, `enabled`).

### Option 2: CLI (`hermex-admin`)

All 14 OAuth2 management subcommands work identically from SSH:

```bash
# Providers
hermex-admin list-oauth-providers
hermex-admin create-oauth-provider --name="Keycloak Corp" --type=oidc \
  --issuer=https://sso.example.com/realms/mail --scopes="openid email profile" \
  --username-claim=email --enabled=on
hermex-admin update-oauth-provider 1 --audience=mail.example.com
hermex-admin delete-oauth-provider 1

# Domain bindings (domain admins scoped to own domains)
hermex-admin list-oauth-bindings [example.com]
hermex-admin bind-oauth-domain 1 example.com --use-builtin=on --require-oauth=off --enabled=on
hermex-admin update-oauth-binding 1 --require-oauth=on
hermex-admin delete-oauth-binding 1

# Built-in PKCE / confidential clients
hermex-admin list-oauth-clients
hermex-admin create-oauth-client thunderbird "Mozilla Thunderbird" \
  --redirect-uris="http://localhost https://localhost" \
  --scopes="openid email profile offline_access mail imap pop3 smtp" \
  --public=on --enabled=on
hermex-admin update-oauth-client 1 --enabled=on
hermex-admin delete-oauth-client 1

# Mailbox grants inspection & revocation
hermex-admin list-oauth-grants alice@example.com
hermex-admin revoke-oauth-grant alice@example.com 12
```

### Option 3: MCP Tools

When an AI operations client connects via Admin MCP (`/admin/mcp`), the same 14 operations are exposed with matching RBAC scope checks:

- **System Read/Write**: `list_oauth_providers`, `create_oauth_provider`, `update_oauth_provider`, `delete_oauth_provider`, `list_oauth_clients`, `create_oauth_client`, `update_oauth_client`, `delete_oauth_client`
- **Domain Read/Write**: `list_oauth_bindings`, `bind_oauth_domain`, `update_oauth_binding`, `delete_oauth_binding`, `list_oauth_grants`, `revoke_oauth_grant`

---

## Configuring Mail Clients

### Mozilla Thunderbird (Built-in Server)

1. Ensure the domain has an active OAuth binding with `use_builtin = on` and register a public client with `http://localhost` (or your redirect URI) in **Built-in OAuth Clients**.
2. Add the account in Thunderbird. If `autoconfig.<domain>` points to your gateway, Thunderbird detects **OAuth2** automatically.
3. Alternatively, set **Authentication method** to **OAuth2** on both **IMAP** (`993`, SSL/TLS) and **SMTP** (`465` SSL/TLS or `587` STARTTLS), enter your credentials + 2FA in the Webmail consent prompt, and approve the requested permissions.
4. Users can review client names, granted scopes, last-used timestamps, and revoke access anytime in **Webmail -> Settings -> Connected Apps**.

---

## Verification

You can inspect OAuth2/OIDC endpoints directly with `curl` and run the built-in live end-to-end suite:

```bash
# Check discovery and JWKS metadata
curl -s https://mail.example.com/.well-known/oauth-authorization-server | jq .
curl -s https://mail.example.com/.well-known/jwks.json | jq .

# Check Thunderbird Autoconfig XML
curl -s "https://mail.example.com/.well-known/autoconfig/mail/config-v1.1.xml?emailaddress=alice@example.com"
```

Run the permanent automated live verification suite (`scripts/e2e/oauth2_test.py`) to test discovery, PKCE `S256` consent/token issuance, refresh rotation, IMAPS/POP3S/SMTP SASL (`OAUTHBEARER` & `XOAUTH2`), HTTP Bearer across DAV/JMAP/EWS/ActiveSync/MAPI-HTTP, Autoconfig, `require_oauth`, and token revocation.
