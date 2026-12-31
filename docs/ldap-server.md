---
title: Read-Only LDAP / LDAPS Server (GAL Export)
sidebar_label: LDAP / LDAPS Server
---

# Read-Only LDAP / LDAPS Server (GAL Export)

hermEX includes a dedicated read-only RFC 4511 LDAPv3 and LDAPS daemon (`hermex-ldap`) that exports GAL users, rooms, contacts, and distribution lists for PBX systems, IP phones, multifunction printers, and internal directories.

## Protocol & Security Model

- **Read-only enforcement**: Write operations (`Add`, `Modify`, `Delete`, `ModifyDN`, `Compare`) always return `unwillingToPerform (53)`.
- **Listeners**: Plaintext LDAPv3 on `:389` (StartTLS OID `1.3.6.1.4.1.1466.20037`) and implicit-TLS LDAPS on `:636` (dev compose: `127.0.0.1:8453` and `127.0.0.1:8454`, health endpoint `:8715`).
- **Fail-closed defaults**: The server stays disabled (`enabled: false`) until enabled in the database, requires TLS (`require_tls: true`) before non-anonymous binds and directory searches, disables mailbox user binds (`allow_user_bind: false`), and disables anonymous directory searches (`allow_anonymous: false`). RootDSE remains readable without authentication without exposing `namingContexts`.
- **Scoped service bind accounts**: Operators create dedicated revocable bind accounts stored as `sha512-crypt` hashes (`cn=<name>,ou=services,<baseDN>`). Secrets are returned once at creation or rotation.
- **Tenant isolation**: A domain-scoped bind returns only active, non-hidden entries from that domain; an org-scoped bind returns only active domains in that organization. Mailbox user binds (when enabled) run through `AuthenticateClient` and conditional access policies (`protocol: "ldap"`).
- **Brute-force protection**: Failed binds feed `authlimit` and `ipdefense` (`ldap` protocol) with tarpitting and lockout.

## Exported Schema

- Users and resources (`inetOrgPerson`, `organizationalPerson`, `person`, `top`): `uid`, `cn`, `sn`, `givenName`, `displayName`, `mail`, `title`, `departmentNumber`, `ou`, `o`, `physicalDeliveryOfficeName`, `telephoneNumber`, `mobile`, `roomNumber`, `memberOf` (direct mailing list DNs visible inside the bind's scope; filterable and returned via explicit request, `*`, or `+`).
- External contacts (`inetOrgPerson`): exported when `include_contacts` is enabled (also includes `memberOf` when listed in visible groups).
- Mailing lists and groups (`groupOfNames`, `top`): `cn`, `displayName`, `mail`, `member` DNs when `include_groups` is enabled.

## Supported Controls & Paging (RFC 2696)

- **Simple Paged Results (`1.2.840.113556.1.4.319`)**: Advertised in RootDSE `supportedControl`. Authenticated binds may page up to `5000` total entries (`MaxLDAPResultsCap`), with each page capped at `max_results`. Anonymous paged searches (when enabled) remain capped at `max_results`.
- **Cookie & abandonment semantics**: Each page returns an opaque single-use cookie rotated on every request; replaying a consumed, expired (2-minute idle TTL), or modified-query cookie returns `unwillingToPerform (53)`. Sending `size=0` with an active cookie abandons the cursor. Up to 8 concurrent paged searches are allowed per connection.
- **Unknown controls (RFC 4511 Section 4.1.11)**: Unknown critical controls return `unavailableCriticalExtension (12)`; unknown non-critical controls are ignored.

## Management (UI, REST, CLI, MCP)

- **Admin Panel**: Open **Directory Sync** (`/admin/ui/ldap`) to configure server settings and manage scoped service bind accounts. Toggle **Publish `_ldap._tcp` and `_ldaps._tcp` DNS SRV records** per domain on the domain detail page.
- **REST API**: `GET/PUT /admin/ldap-server/settings`, `GET/POST /admin/ldap-server/binds`, `PUT /admin/ldap-server/binds/{id}`, `POST /admin/ldap-server/binds/{id}/rotate`, `DELETE /admin/ldap-server/binds/{id}`.
- **CLI**: `show-ldap-server-settings`, `set-ldap-server-settings`, `list-ldap-server-binds`, `create-ldap-server-bind`, `update-ldap-server-bind`, `rotate-ldap-server-bind`, `delete-ldap-server-bind`, and `update-domain <domain> --ldap-srv=on|off`.
- **MCP**: `show_ldap_server_settings`, `set_ldap_server_settings`, `list_ldap_server_binds`, `create_ldap_server_bind`, `update_ldap_server_bind`, `rotate_ldap_server_bind`, `delete_ldap_server_bind`, and `ldap_srv_enabled` in `update_domain`.

## DNS SRV Records (Optional)

When `ldap_srv_enabled` is enabled on a domain, `PrescribeDomainDNS`, `check-dns`, and Managed DNS Sync include:

- `_ldap._tcp.<domain> SRV 0 0 389 <hostname>`
- `_ldaps._tcp.<domain> SRV 0 0 636 <hostname>`

## Configuration Keys (`config.json`)

- `ldap_addr`: TCP listen address for LDAPv3 + StartTLS (default `:389`).
- `ldaps_addr`: Optional TCP listen address for implicit-TLS LDAPS (e.g. `:636`).
- `health_addrs.ldap`: Health endpoint address on bare-metal deployments (default `127.0.0.1:8715`).

## Firewall (`install.sh`)

- `install.sh` leaves TCP `389` and `636` closed in `firewalld` and `ufw` by default during both `install` and `update`.
- Pass `--open-ldap` to `install.sh install` or `install.sh update` to open TCP `389` and `636` when exposing the directory to external clients.
