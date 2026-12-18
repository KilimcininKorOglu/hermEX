---
title: SCIM 2.0 Provisioning
description: Real-time user and group lifecycle provisioning from Entra ID, Okta, OneLogin, and RFC 7643/7644 clients.
---

# SCIM 2.0 Provisioning (RFC 7643 / 7644)

hermEX exposes a SCIM 2.0 service provider under `/scim/v2` so cloud identity providers (Microsoft Entra ID, Okta, OneLogin, Authentik, JumpCloud) can create, update, suspend, and group-manage mail accounts in real time over HTTPS without exposing LDAP/AD ports.

## Endpoints

Both the mail front door and the admin host serve the same `/scim/v2` API:

- Mail FQDN: `https://mail.example.com/scim/v2` (routed by `hermex-gateway` exclusively for `/scim/v2/` to `hermex-admin`)
- Admin host: `https://admin.example.com/scim/v2`

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/scim/v2/ServiceProviderConfig` | RFC 7643 capabilities (`patch`, `filter`, `sort`, `etag`, `changePassword`) |
| `GET` | `/scim/v2/ResourceTypes` | `User` and `Group` resource definitions (rejects `filter` with `403`) |
| `GET` | `/scim/v2/Schemas` | `User`, `EnterpriseUser`, and `Group` schemas |
| `GET` | `/scim/v2/Users` | List and filter users (`startIndex`, `count` max `200`, `sortBy`, `sortOrder`, `attributes`, `excludedAttributes`) |
| `POST` | `/scim/v2/Users` | Create a mailbox user and apply domain `create_defaults` |
| `POST` | `/scim/v2/Users/.search` | Search users via JSON `SearchRequest` |
| `GET` / `PUT` / `PATCH` / `DELETE` | `/scim/v2/Users/{id}` | Retrieve, replace, atomically patch, or deprovision a user (supports weak `ETag`, `If-None-Match`, `If-Match`) |
| `GET` | `/scim/v2/Groups` | List and filter distribution-list groups |
| `POST` | `/scim/v2/Groups` | Create a normal distribution list and sync members |
| `POST` | `/scim/v2/Groups/.search` | Search groups via JSON `SearchRequest` |
| `GET` / `PUT` / `PATCH` / `DELETE` | `/scim/v2/Groups/{id}` | Retrieve, replace, patch (`add`/`replace`/`remove` members), or delete a group |
| `POST` | `/scim/v2/.search` | Combined user and group search |

## Authentication & Scoping

All SCIM requests require `Authorization: Bearer hxscim_...`. Tokens are stored as SHA-256 hashes and shown once at creation.

- **Scope:** `domain` (single domain), `org` (all domains dynamically attached to one organization), or `system` (every domain).
- **Delete mode:** `suspend` (default) sets account status to suspended, revokes active sessions, and preserves the mailbox; `hard_delete` deletes the user row while preserving maildir files and returns `409 Conflict` when a litigation hold is active.
- **Isolation:** SCIM metadata lives in `scim_user_links` and `scim_group_links`, keeping `users.externid` and `mlists.externid` untouched for LDAP/AD sync.

## Attribute & Group Mapping

| SCIM Attribute | hermEX Target |
|---|---|
| `userName` | Primary email login (`users.username`) |
| `displayName`, `name.givenName`, `name.familyName`, `name.honorificPrefix`, `nickName`, `title` | MAPI directory properties (`user_properties`) |
| `urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:organization` / `department` | `PrCompanyName` / `PrDepartmentName` |
| `phoneNumbers` (`work`, `mobile`, `home`) | Business, mobile, and home phone properties |
| `emails` (secondary values within token scope) | Account aliases |
| `active` | `UserStatusActive` / `UserStatusSuspended` (omitted defaults to `true`; setting `false` revokes sessions immediately) |
| `password` | Optional on create; when omitted, a 128-character cryptographic random password is generated with `must_change_password=false` for SSO compatibility |
| Group `displayName` | Email-shaped values are used directly within scope; plain names (for example `Engineering`) map to an ASCII slug at the token's `default_domain` (for example `engineering@example.com`), while the original label is kept in `scim_group_links` |

## Administration (UI, CLI, MCP)

- **Admin Panel:** Navigate to **Directory -> SCIM 2.0 Provisioning** (`/admin/ui/scim`) to create, enable/disable, or revoke tokens.
- **CLI:**
  ```sh
  hermex-admin -config /etc/hermex/config.json create-scim-token "Entra ID" --scope=domain --domain=example.com --default-domain=example.com --delete-mode=suspend --expires-days=365
  hermex-admin -config /etc/hermex/config.json list-scim-tokens
  hermex-admin -config /etc/hermex/config.json set-scim-token-status <id> disabled
  hermex-admin -config /etc/hermex/config.json revoke-scim-token <id>
  ```
- **MCP:** `list_scim_tokens`, `create_scim_token`, `set_scim_token_status`, and `revoke_scim_token`.
