---
id: sso-oidc-saml
title: Web SSO (OIDC, OAuth2 & SAML 2.0)
sidebar_label: Web SSO (OIDC & SAML)
sidebar_position: 10
description: Configure enterprise browser Single Sign-On for hermEX Webmail and Admin Panel with Keycloak, Microsoft Entra ID, Authentik, SAML 2.0 SP metadata, Single Logout, and break-glass recovery.
keywords: [hermEX SSO, OIDC, SAML 2.0, Keycloak, Microsoft Entra ID, Authentik, Webmail SSO, Admin SSO, Single Logout, PKCE]
---

# Web SSO (OIDC, OAuth2 & SAML 2.0)

hermEX provides built-in enterprise browser **Single Sign-On (SSO)** across both **Webmail** and the **Admin Panel** using **OpenID Connect (OIDC)**, **OAuth 2.0**, and **SAML 2.0**. A single provider registry in MariaDB (`sso_providers`) is evaluated dynamically across all pods with zero daemon restarts.

For IMAP, POP3, SMTP, ActiveSync, EWS, DAV, and MAPI/HTTP client token authentication (`XOAUTH2` / `OAUTHBEARER` / HTTP Bearer), see [OAuth2, OIDC & SASL Modern Auth](./oauth2-modern-auth.md).

---

## Architecture & Portal Isolation

| Portal / Capability | Behavior | Endpoints (`<slug>` = provider slug) |
|---|---|---|
| **Webmail SPA** | Active SSO buttons rendered on `/login`; domain hints via `?email=` match domain bindings | Start: `/api/v1/auth/sso/<slug>/login`<br/>OIDC Callback: `/api/v1/auth/sso/<slug>/callback`<br/>SAML ACS: `/api/v1/auth/sso/<slug>/acs`<br/>SAML SP Metadata: `/api/v1/auth/sso/<slug>/metadata`<br/>SAML SLO: `/api/v1/auth/sso/<slug>/slo` |
| **Admin Panel** | Independent `admin_enabled` toggle; requires active hermEX Admin/RBAC role (fail-closed) | Start: `/admin/sso/auth/<slug>/login`<br/>OIDC Callback: `/admin/sso/auth/<slug>/callback`<br/>SAML ACS: `/admin/sso/auth/<slug>/acs`<br/>SAML SP Metadata: `/admin/sso/auth/<slug>/metadata`<br/>SAML SLO: `/admin/sso/auth/<slug>/slo` |
| **Account Resolution** | Matches only pre-existing, active accounts (primary address, alternate login, or active alias) | Rejected when missing or suspended (no automatic JIT provisioning) |
| **Multi-Pod Routing** | Transient PKCE/SAML request state, replay cache, and SSO sessions live in MariaDB (`sso_auth_states`, `sso_assertion_replays`, `sso_sessions`) | Shared across gateway and backend pods without sticky sessions |

---

## Portal & Security Controls

- **Portal Scope (`webmail_enabled`, `admin_enabled`)**: Each provider independently enables browser SSO on Webmail, the Admin Panel, or both.
- **Fail-Closed Admin Authority**: Enabling `admin_enabled` never elevates ordinary mailbox accounts. After validating the external IdP token or SAML assertion, `hermex-admin` verifies existing MariaDB administrative permissions and refuses non-admin accounts with zero session cookies set.
- **Local 2FA (`enforce_local_2fa`)**: By default, completing IdP SSO skips the secondary hermEX TOTP/passkey prompt. Enable `enforce_local_2fa` per provider when hardware passkey or TOTP step-up is required inside hermEX after SSO.
- **Per-Domain Password Policy (`enforce_sso`)**: Binding a domain to a provider in **Web SSO -> Bind domain** shows a domain-matched hint on the Webmail login screen and optionally blocks password login (`POST /api/v1/auth/login` HTTP `403`) for mailboxes under that domain while keeping client app passwords and Break-Glass Admin recovery unaffected.
- **Portal Password Suppression (`disable_password_login`) & Break-Glass**: Hides the HTML username/password login form on portals where enabled SSO providers enforce it. Administrators retain an emergency recovery path via `/admin/ui/login?local=1` (as well as API automation and headless `hermex-admin` CLI).
- **Single Logout (SLO)**: Signing out initiates OIDC RP-Initiated Logout (`end_session_endpoint` with `id_token_hint`) or signed HTTP-Redirect SAML `LogoutRequest`. Incoming signed IdP SAML `LogoutRequest` calls revoke all matching `sso_sessions` and clear browser cookies.
- **Protocol Hardening**: Enforces OIDC PKCE (`S256`), single-use `state` + `nonce`, JWKS RSA/ECDSA signature checks, `userinfo` `sub` binding, SSRF private-IP/DNS-rebinding guards, SAML `<!DOCTYPE>`/`<!ENTITY>` XML rejection, duplicate `ID` and XML Signature Wrapping (XSW) defenses, RSA-SHA256 Exclusive C14N validation, strict `Recipient`/`Audience`/`InResponseTo`/temporal bounds, single-use assertion replay protection, and optional `EncryptedAssertion` (`RSA-OAEP` SHA-1/SHA-256/SHA-512 with AES-GCM or AES-CBC). Client secrets and SAML SP private keys are encrypted at rest with AES-GCM (`key_secret`).

---

## Step-by-Step Provider Examples

Replace `mail.example.com` and `admin.example.com` with your public Webmail and Admin Panel hostnames. Choose a lowercase URL-safe slug (for example `keycloak`, `entra`, or `authentik`).

### Option 1: Keycloak (OIDC)

1. In Keycloak Admin Console, select your realm and go to **Clients -> Create client**.
2. Set **Client type** to `OpenID Connect` and **Client ID** to `hermex-web`.
3. Enable **Client authentication** (`On`, confidential client) and keep **Standard flow** checked.
4. Set **Valid redirect URIs**:
   - `https://mail.example.com/api/v1/auth/sso/keycloak/callback`
   - `https://admin.example.com/admin/sso/auth/keycloak/callback`
5. Set **Valid post logout redirect URIs**:
   - `https://mail.example.com/login`
   - `https://admin.example.com/admin/ui/login`
6. Copy the generated **Client secret** from the **Credentials** tab.
7. Register the provider in **hermEX Admin -> Web SSO (OIDC / SAML)** or via CLI:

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

8. (Optional) Bind your mail domain (`example.com`) so users typing `@example.com` are routed directly to Keycloak or forced to use SSO:

```bash
hermex-admin -config /etc/hermex/config.json bind-sso-domain 1 example.com --enforce-sso=on --enabled=on
```

---

### Option 2: Keycloak (SAML 2.0)

1. Create the SAML provider in hermEX pointing at your Keycloak SAML IdP descriptor URL (or `--sso-url=...`) so hermEX generates its SP X.509 certificate and private key automatically:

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

2. Import Keycloak's SAML IdP descriptor XML URL directly (`https://sso.example.com/realms/corp/protocol/saml/descriptor`):

```bash
hermex-admin -config /etc/hermex/config.json import-sso-metadata 1 \
  --url=https://sso.example.com/realms/corp/protocol/saml/descriptor
```

3. In Keycloak **Clients -> Create client**, set **Client type** to `SAML` (or click **Import client** using hermEX Webmail SP Metadata URL `https://mail.example.com/api/v1/auth/sso/keycloak-saml/metadata`).
4. To enable both Webmail and Admin on SAML clients, configure:
   - **Client ID** (or Master SAML Processing URL): `https://mail.example.com/api/v1/auth/sso/keycloak-saml/metadata`
   - **Valid redirect URIs / Assertion Consumer Service POST Binding URL**:
     - `https://mail.example.com/api/v1/auth/sso/keycloak-saml/acs`
     - `https://admin.example.com/admin/sso/auth/keycloak-saml/acs`
   - **Logout Service Redirect/POST Binding URL**:
     - `https://mail.example.com/api/v1/auth/sso/keycloak-saml/slo`
     - `https://admin.example.com/admin/sso/auth/keycloak-saml/slo`
   - Enable **Sign assertions** (`On`). If **Client signature required** is `On`, upload the **hermEX SP Certificate (PEM)** shown on the provider detail page into Keycloak **Keys -> Signing keys config**.
5. Under **Client scopes -> email mapper**, add a **User Property** mapper mapping `email` to SAML Attribute Name `email` (or configure `NameID format` = `emailAddress`). If Admin Panel uses its separate Entity ID (`https://admin.example.com/admin/sso/auth/keycloak-saml/metadata`), create a dedicated second SAML client in Keycloak for the Admin Portal using the same `saml_idp_entity_id` or two distinct slugs (`corp-saml-web` and `corp-saml-admin`).

---

### Option 3: Microsoft Entra ID (OIDC)

1. In **Microsoft Entra Admin Center -> Identity -> Applications -> App registrations -> New registration**:
   - **Name**: `hermEX Webmail`
   - **Supported account types**: Single tenant (`Accounts in this organizational directory only`)
   - **Redirect URI** (Web):
     - `https://mail.example.com/api/v1/auth/sso/entra/callback`
     - Additional Web URI: `https://admin.example.com/admin/sso/auth/entra/callback`
2. Go to **Certificates & secrets -> New client secret**, copy the secret **Value**.
3. Go to **Token configuration -> Add optional claim -> ID**: ensure `email` (or `preferred_username`) is included so Entra emits the mailbox address.
4. Register in hermEX (replace `<TENANT_ID>` and `<CLIENT_ID>`):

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

### Option 4: Microsoft Entra ID (SAML 2.0)

1. Create a **non-gallery Enterprise Application** in **Microsoft Entra ID -> Enterprise applications -> New application -> Create your own application**.
2. Go to **Single sign-on -> SAML -> Basic SAML Configuration**:
   - **Identifier (Entity ID)**: `https://mail.example.com/api/v1/auth/sso/entra-saml/metadata`
   - **Reply URL (ACS URL)**: `https://mail.example.com/api/v1/auth/sso/entra-saml/acs`
   - **Logout URL**: `https://mail.example.com/api/v1/auth/sso/entra-saml/slo`
3. Under **Attributes & Claims**, note the claim URI for the user's primary mail address (default `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress` or `user.mail`).
4. Copy the **App Federation Metadata Url** under **SAML Certificates**.
5. Create the provider in hermEX with Entra's App Federation Metadata URL (set `--email-attr` to the Entra claim URI and `--sign-requests=off` unless you upload a verification certificate to Entra ID) and import metadata:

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

To expose the Admin Panel via Entra SAML separately, register a second Enterprise Application with `https://admin.example.com/admin/sso/auth/<admin-slug>/metadata`, `.../acs`, and `.../slo`.

---

### Option 5: Authentik (OIDC & SAML 2.0)

#### Authentik OIDC

1. In Authentik Admin -> **Applications -> Providers -> Create -> OAuth2/OpenID Provider**:
   - **Client type**: `Confidential`
   - **Redirect URIs/Origins (RegEx)**:
     - `https://mail.example.com/api/v1/auth/sso/authentik/callback`
     - `https://admin.example.com/admin/sso/auth/authentik/callback`
   - **Scopes**: `openid`, `email`, `profile`
2. Attach an Application (`slug`: `hermex`) to the provider, note the **OpenID Configuration Issuer** (`https://auth.example.com/application/o/hermex/`), **Client ID**, and **Client Secret**.
3. Create the provider in hermEX:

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

1. Create a `saml2` provider in hermEX (`--slug=authentik-saml`, `--email-attr=http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress`).
2. In Authentik Admin -> **System -> Certificates**, ensure a signing certificate is generated.
3. Under **Applications -> Providers -> Create -> SAML Provider**:
   - **ACS URL**: `https://mail.example.com/api/v1/auth/sso/authentik-saml/acs`
   - **Issuer / Entity ID**: `https://auth.example.com`
   - **Service Provider Binding**: `Post`
   - **Audience**: `https://mail.example.com/api/v1/auth/sso/authentik-saml/metadata`
   - **Signing Certificate**: select your Authentik signing key
   - Optionally import hermEX **SP Certificate (PEM)** in Authentik Certificates to enable request signature verification (`--sign-requests=on`).
4. Copy the Authentik SAML Provider **Download Metadata** URL and run `hermex-admin ... import-sso-metadata <id> --url=<METADATA_URL>`.

---

## Managing Keys, CLI & MCP Reference

### Rotating SAML SP Certificates

When rotating the hermEX SAML Service Provider certificate and private key, regenerate them via Admin Panel (**Web SSO -> Provider -> Rotate SAML SP keypair**) or CLI, then re-fetch `/api/v1/auth/sso/<slug>/metadata` (or `/admin/sso/auth/<slug>/metadata`) at your IdP:

```bash
hermex-admin -config /etc/hermex/config.json rotate-sso-sp-key 1
```

### CLI Commands (`hermex-admin`)

| Command | Description |
|---|---|
| `list-sso-providers` | List all configured Web SSO providers |
| `create-sso-provider [options]...` | Create an OIDC, OAuth 2.0, or SAML 2.0 SSO provider |
| `update-sso-provider <id> [options]...` | Update endpoints, certificates, portal flags, or secret settings |
| `delete-sso-provider <id>` | Delete an SSO provider and its domain bindings |
| `import-sso-metadata <id> --url=<url> \| --file=<xml>` | Import IdP Entity ID, SSO/SLO URLs, and signing certificates |
| `rotate-sso-sp-key <id>` | Generate a new RSA 2048 SP certificate and private key |
| `list-sso-bindings [domain]` | List per-domain Web SSO bindings |
| `bind-sso-domain <provider-id> <domain> [options]...` | Attach a domain to an SSO provider (`--enforce-sso=on\|off`) |
| `update-sso-binding <binding-id> [options]...` | Update `enforce_sso`, provider, or enabled state |
| `delete-sso-binding <binding-id>` | Remove a domain SSO binding |

### MCP Tools

All CLI operations are mirrored 1:1 on the Admin MCP server (`/admin/mcp`):

- `list_sso_providers`, `create_sso_provider`, `update_sso_provider`, `delete_sso_provider`
- `import_sso_metadata`, `rotate_sso_sp_key`
- `list_sso_bindings`, `bind_sso_domain`, `update_sso_binding`, `delete_sso_binding`

---

## Recovery (Break-Glass Admin Login)

If `disable_password_login` is enabled and an external Identity Provider becomes unreachable, administrators can recover panel access without database edits:

1. Navigate directly to **`https://admin.example.com/admin/ui/login?local=1`**.
2. Sign in with a local hermEX System Administrator email and password (plus hardware Passkey or TOTP if enabled).
3. Temporarily disable `admin_enabled` or `disable_password_login`, or execute headless changes via SSH using `hermex-admin -config /etc/hermex/config.json update-sso-provider <id> --disable-password-login=off`.
