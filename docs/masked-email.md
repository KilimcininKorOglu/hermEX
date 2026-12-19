# Disposable Masked Emails

Masked Emails let users generate random, site-specific aliases linked to their primary mailbox without exposing their real address. Compromised aliases can be muted immediately or deleted permanently as non-reusable tombstones.

## Lifecycle States

| State                 | Inbound SMTP                                      | Outbound Send-As | Login  | Counts Against Quota | Mutable   |
|-----------------------|---------------------------------------------------|------------------|--------|----------------------|-----------|
| `pending`             | Accepted (transitions to `enabled` on first mail) | Allowed          | Denied | Yes                  | Yes       |
| `enabled`             | Accepted                                          | Allowed          | Denied | Yes                  | Yes       |
| `disabled` (muted)    | Rejected `550 5.1.1` before catch-all             | Denied           | Denied | Yes                  | Yes       |
| `deleted` (tombstone) | Rejected `550 5.1.1` before catch-all             | Denied           | Denied | No                   | Immutable |

Deleted addresses stay reserved in `masked_emails` so neither another user nor a regular alias/user creation call can claim them later.

## Formats and Domains

- `words` (default): `word1.word2.NNNN@domain`, or `prefix.word.NNNN@domain` when an optional custom prefix is permitted.
- `alnum`: `m-<10-chars>@domain`, or `prefix.<8-chars>@domain`.
- Generation uses `crypto/rand` and checks collisions against `users`, `altnames`, `aliases`, `mlists`, and `masked_emails`.
- Users may create aliases on their primary domain and, when `allow_domain_aliases` is enabled, on active domain aliases targeting that domain.

## Webmail, JMAP, and Protocol Parity

- **Webmail API:** `GET/POST /api/v1/masked-emails`, `PUT/DELETE /api/v1/masked-emails/{id}`.
- **Webmail SPA:** Manage aliases at `/masked-emails`, create one directly from the Compose `From` dropdown, and reply automatically using the masked alias that received the original message (`replyParams` / `replyAllParams` also exclude all own aliases from `Cc`).
- **JMAP Extension:** Advertises `https://www.fastmail.com/dev/maskedemail` when enabled in `masked_email_settings` and implements `MaskedEmail/get` and `MaskedEmail/set` (`create`, `update`, `destroy`).
- **Authentication Isolation:** Masked email addresses are never added to login resolution (`users`/`altnames`/`aliases`), so authentication is refused across Webmail, Admin, IMAP, POP3, SMTP AUTH, EWS, ActiveSync, MAPI, DAV, Sieve, and JMAP.
- **Send-As Parity:** `Identities()` includes only active (`pending` or `enabled`) masked emails on active domains/domain aliases, so `sendas.Resolve` enforces identical authorization across Webmail, SMTP submission, EWS, ActiveSync, and JMAP.

## Admin Panel, CLI, and MCP

Operator policy lives in MariaDB (`masked_email_settings`) and is evaluated dynamically without daemon restart:

- **Admin Panel:** System limits/settings card (`POST /admin/ui/limits/masked-email`), REST API (`GET/PUT /admin/masked-email-settings` system-admin only, `GET /admin/masked-emails` and `PUT /admin/masked-emails/{id}/state` scoped to system or domain admin).
- **CLI:**
  - `hermex-admin masked-email-settings [--enabled=on|off] [--max-per-user=N] [--default-format=words|alnum] [--allow-prefix=on|off] [--allow-domain-aliases=on|off]`
  - `hermex-admin list-masked-emails [--domain-id=N] [--state=S] [--q=TEXT]`
  - `hermex-admin set-masked-email-state <public-id> <pending|enabled|disabled|deleted>`
- **MCP:** `show_masked_email_settings`, `set_masked_email_settings`, `list_masked_emails`, `set_masked_email_state`, plus `masked_email_settings` inside `show_system_settings`.
