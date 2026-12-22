# Mailbox Audit Logging

Mailbox Audit Logging records reads, moves/copies, deletes, exports, `Send As`, and `Send on Behalf` events on shared, delegated, impersonated, or admin-accessed mailboxes inside the existing tamper-evident `audit_events` hash chain (`category = "mailbox"`).

## Policy Defaults

Settings live in `mailbox_audit_settings` and are evaluated dynamically across daemons without restart:

- `enabled`: `true`
- `delegate_read`, `delegate_move`, `delegate_delete`, `delegate_export`, `delegate_send`: `true`
- `admin_access`: `true`
- `owner_access`, `owner_read`, `owner_move`, `owner_delete`, `owner_export`: `false` (opt-in to avoid high-volume logging)

Denied operations are always recorded regardless of toggle state. Message bodies, raw MIME payloads, passwords, tokens, and secrets are stripped before persistence; subjects are clamped to 256 bytes.

## Instrumented Surfaces

- **Webmail API:** message read, move, copy, delete, `.eml` export, bulk ZIP export, attachments ZIP export, `Send As` / `Send on Behalf`.
- **IMAP:** shared/Other Users `FETCH`, `COPY`, `MOVE`, `EXPUNGE`.
- **EWS:** impersonated/delegated `GetItem`, `MoveItem`, `CopyItem`, `DeleteItem`, `ExportItems`.
- **JMAP:** shared-account `Email/get`, `Email/set` move/destroy, `EmailSubmission/set`.
- **MAPI / ROP:** delegated `RopOpenMessage`, `RopMoveCopyMessages`, `RopDeleteMessages`, `Send As` / `Send on Behalf`.
- **ActiveSync / DAV / MTA:** existing `Send As` / `Send on Behalf` and shared DAV access events.
- **Admin:** held-item `.eml` export (`REST` and `UI`).

## Query & Management Surfaces

- **Admin UI:** `/admin/ui/mailbox-audit` (requires `AuditReader`, `ComplianceAdmin`, `SystemAdmin`, or scoped `DomainAdmin`).
- **REST API:** `GET /admin/mailbox-audit`, `GET /admin/mailbox-audit/export?format=json|ndjson|csv`, `GET/PUT /admin/mailbox-audit/settings`.
- **CLI:** `search-mailbox-audit`, `show-mailbox-audit-settings`, `set-mailbox-audit-settings`.
- **MCP:** `search_mailbox_audit`, `show_mailbox_audit_settings`, `set_mailbox_audit_settings`.
