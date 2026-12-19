---
title: Dynamic Distribution Groups and Domain Aliases
sidebar_label: Dynamic Groups & Domain Aliases
description: Real-time query-based distribution groups and secondary alias domains mirroring primary domain mailboxes, aliases, lists, and policies.
---

# Dynamic Distribution Groups and Domain Aliases

hermEX supports query-based dynamic distribution groups (`list_type = 3`) and domain aliases (`domain_aliases`) across MariaDB, SMTP/MTA, client protocols, Admin Panel, Webmail, DNS, CLI, and MCP.

## Dynamic Distribution Groups

Dynamic distribution groups compute their member list on demand from directory attributes instead of maintaining a static member table.

- **Scope isolation**: Evaluation stays inside the list's organization (`org_id != 0`) or primary domain (`org_id == 0`).
- **Supported attributes**: `department`, `office`, `title`, `company`, and `domain`.
- **Structured rules**: Combine rules with `match_mode` (`all` or `any`) using operators `equals`, `not_equals`, `contains`, `not_contains`, and `starts_with`.
- **Filter expression**: Optional Exchange-style boolean expression supporting `=`, `==`, `-eq`, `!=`, `<>`, `-ne`, `CONTAINS`, `-contains`, `NOT CONTAINS`, `-notcontains`, `STARTS_WITH`, `-startswith`, `LIKE`, `-like`, `NOT LIKE`, `-notlike`, `AND`, `-and`, `OR`, `-or`, `NOT`, `-not`, and parentheses. When both `rules` and `expression` are set, both must match (`AND`). Expressions are parsed into an in-memory AST with strict size (`2048` bytes), depth (`16`), and token (`128`) limits; no SQL interpolation is ever performed.
- **Exclusions and mailbox types**: Exclude explicit addresses via `exclude_addresses`, and optionally include shared mailboxes (`include_shared`) or rooms/equipment (`include_rooms`).

### Admin Panel, REST, CLI, and MCP

- **REST endpoints**: `GET /admin/mlists`, `POST /admin/mlists/dynamic`, `POST /admin/mlists/dynamic/preview`, `GET/PUT /admin/mlists/{addr}/filter`.
- **Admin UI**: Configure structured rules, boolean expressions, exclusions, and live member preview on the Mailing Lists pages.
- **CLI commands**:
  - `hermex-admin create-mlist <list@domain> --type=dynamic [--priv=...] [--match=all|any] [--rule=field:op:value] [--expr="..."] [--exclude=a@b] [--include-shared] [--include-rooms]`
  - `hermex-admin set-mlist-filter <list@domain> ...`
  - `hermex-admin preview-mlist-filter <domain> ...`
  - `hermex-admin show-mlist <list@domain>` (shows stored filter and live computed members)
- **MCP tools**: `create_mlist` (with `type: 3` and `filter`), `show_mlist`, `set_mlist_filter`, and `preview_mlist_filter`.
- **Webmail & protocols**: Webmail lists dynamic groups as read-only computed groups (`computed: true`, `dynamic: true`) with live member browsing. EWS `ExpandDL` and NSPI address-book expansion resolve live members automatically.

## Domain Aliases (Alias Domains)

A domain alias mirrors every active mailbox, user alias, altname, plus-addressing route, catch-all, forward, and distribution list (including dynamic groups) of a primary target domain under a secondary domain name.

- **No collisions or chaining**: A name cannot exist as both a primary domain and a domain alias. Standalone mailboxes, lists, or alias chains cannot target an alias domain.
- **Authentication and login**: Users can sign in with `user@alias.domain` across SMTP, IMAP, POP3, Sieve, EWS, ActiveSync, MAPI/HTTP, DAV, JMAP, and Webmail. Webmail normalizes sessions to the canonical primary username.
- **Send-As and DKIM**: When `allow_send_as` is enabled, users receive `@alias.domain` identities (enforced by `sendas.Resolve` across protocols). Alias domains can hold dedicated DKIM keys and rotation policies stored in `dkim_keys` and `dkim_rotation_policies`; deleting an alias or purging its target domain removes those keys.
- **Policy inheritance**: AV scan policy, spam threshold, split-domain relay host, branding, sender display-name templates, SMTP gateway routing, egress IP pool lookup, OAB proxy addresses, and Anti-BEC internal domain recognition inherit from the target domain automatically.
- **Gateway discovery**: Active alias domains serve `autoconfig.<alias>`, `mta-sts.<alias>` (when `mta_sts_enabled`), WKD (when `wkd_enabled`), and ACME SAN entries.

### Admin Panel, REST, DNS, CLI, and MCP

- **REST endpoints**: `GET/POST /admin/domain-aliases`, `GET/PUT/DELETE /admin/domain-aliases/{id}`, `GET /admin/domain-aliases/{id}/dns`, `GET /admin/domain-aliases/{id}/dnscheck`, `POST /admin/domain-aliases/{id}/dkim/generate`, `PUT /admin/domain-aliases/{id}/dkim/enable`, `POST /admin/domain-aliases/{id}/dkim/delete`. Creating and deleting aliases requires system administrator privileges.
- **CLI commands**:
  - `hermex-admin list-domain-aliases [target-domain]`
  - `hermex-admin show-domain-alias <alias-domain|id>`
  - `hermex-admin create-domain-alias <alias-domain> <target-domain> [--allow-send-as=on|off] [--mta-sts=on|off] [--wkd=on|off] [--dane=on|off]`
  - `hermex-admin update-domain-alias <alias-domain|id> [--status=active|suspended] [--allow-send-as=on|off] [--mta-sts=on|off] [--wkd=on|off] [--dane=on|off]`
  - `hermex-admin delete-domain-alias <alias-domain|id>`
  - Existing `dns-records`, `check-dns`, `generate-dkim`, `list-dkim`, `enable-dkim`, `activate-dkim`, and `delete-dkim` commands also accept alias domain names.
- **MCP tools**: `list_domain_aliases`, `show_domain_alias`, `create_domain_alias`, `update_domain_alias`, `delete_domain_alias`, plus alias support on `dns_records`, `check_dns`, `list_dkim`, `generate_dkim`, `enable_dkim`, `activate_dkim`, and `delete_dkim`.
