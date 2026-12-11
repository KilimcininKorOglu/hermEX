---
id: compliance-dlp-ediscovery-audit
title: Compliance, DLP, Journaling, eDiscovery & MRM
sidebar_label: Compliance & eDiscovery
sidebar_position: 13
description: Configure Transport Rules, moderation queues, Data Loss Prevention (DLP), MS-XJRNL envelope journaling, Litigation Hold, multi-mailbox KQL eDiscovery, MRM retention with Online Archive, and hash-chained audit logs in hermEX.
keywords: [hermEX compliance, DLP, transport rules, moderation, MS-XJRNL journaling, litigation hold, eDiscovery, KQL, MRM retention, Online Archive, audit trail]
---

# Compliance, DLP, Journaling, eDiscovery & MRM

hermEX implements a complete compliance, data governance, and legal discovery stack across mail transport (`cmd/mta`, `cmd/relay`), mailbox storage (`internal/objectstore`), client protocols (EWS, ActiveSync, IMAP, JMAP, MAPI/HTTP, Webmail), CLI (`hermex-admin`), Admin Panel (`/admin/ui/*`), and MCP tools (`/admin/mcp`). All policy evaluations resolve dynamically from MariaDB without daemon restarts.

---

## 1. Transport Rules & Message Moderation

Transport Rules evaluate every message traversing `cmd/mta` and `cmd/relay` across three ordered scope tiers: `global` -> `org` -> `domain`, ordered within each tier by `priority ASC, id ASC`.

### Conditions, Exceptions & Actions

- **Conditions & Exceptions (`AND`-combined)**: `senders`, `sender_domains`, `recipients`, `recipient_domains`, `subject_contains`, `subject_regex`, `body_regex`, RFC 5322 `headers` (substring or RE2 regex), `attachment_extensions`, `attachment_types`, `attachment_name_regex`, `min_size_bytes`, `max_size_bytes`, and traffic `direction` (`any`, `inbound`, `outbound`, `internal`).
- **Actions**:
  - `block`: Reject with RFC 3463 enhanced status code and custom `reject_reason`.
  - `drop`: Silently discard delivery.
  - `redirect_to` / `bcc_to`: Reroute recipients or add compliance copies.
  - `add_headers`: Inject RFC 5293 headers (`X-*`).
  - `disclaimer`: Append or prepend HTML/text legal disclaimers (`location`: `append` or `prepend`, with `fallback_action`: `ignore`, `wrap`, or `reject` for signed messages).
  - `moderate`: Hold message in the moderation queue (`POST /admin/moderation/{id}/approve` or `reject`, with optional auto-expiration `expire_hours` up to `8760`).

### REST, CLI & MCP Parity

| Operation | HTTP Endpoint | CLI (`hermex-admin`) | MCP Tool |
|---|---|---|---|
| List / Create transport rules | `GET`/`POST /admin/transport-rules` | `list-transport-rules`, `create-transport-rule` | `list_transport_rules`, `create_transport_rule` |
| Show / Update / Delete rule | `GET`/`PUT`/`DELETE /admin/transport-rules/{id}` | `show-transport-rule`, `update-transport-rule`, `delete-transport-rule` | `show_transport_rule`, `update_transport_rule`, `delete_transport_rule` |
| List / Show moderation queue | `GET /admin/moderation`, `/admin/moderation/{id}` | `list-moderation [status]`, `show-moderation <id>` | `list_moderation`, `show_moderation` |
| Approve / Reject moderated item | `POST /admin/moderation/{id}/approve`, `/reject` | `approve-moderation <id>`, `reject-moderation <id>` | `approve_moderation`, `reject_moderation` |
| Moderation expiration setting | `GET`/`PUT /admin/moderation/settings` | `set-moderation-settings [hours]` | `show_moderation_settings`, `set_moderation_settings` |

:::note Role scope
`ComplianceAdmin` can manage Transport Rules, DLP rules, Journal rules, and moderation queues globally without requiring full `SystemAdmin` access. Read-only roles (`SystemAdminRO`, `DomainAdminRO`) can view rules but are blocked from mutating or downloading sensitive compliance artifacts.
:::

---

## 2. Data Loss Prevention (DLP)

DLP evaluates outgoing, incoming, and internal mail subjects, bodies, and optionally extracted attachments (`scan_attachments: true`) against built-in detectors, keyword lists (up to 100), and RE2 regular expressions (up to 20).

### Built-in Detectors & Actions

- **Detectors**: `credit_card` (Luhn validated), `iban` (MOD-97 validated), `tr_tckn` (Turkish national ID checksum), `tr_vkn` (Turkish tax ID checksum), `us_ssn`.
- **Actions**: `block`, `warn` (with optional user override recorded as `override`), `moderate` (routes to moderator list), or `audit`.
- **Privacy Guarantee**: Matched values in `dlp_incidents` are strictly masked (`masked_preview`) so raw card numbers or national IDs are never persisted in logs or incident tables.

```bash
# Dry-run active DLP rules without sending a message
hermex-admin test-dlp alice@example.com partner@external.test \
  "Card Details" "Please charge 4111111111111111"

# Create a DLP rule from JSON file via CLI
hermex-admin create-dlp-rule @/root/dlp-pci.json

# List and purge older DLP incidents
hermex-admin list-dlp-incidents block 50
hermex-admin purge-dlp-incidents 90
```

REST endpoints: `/admin/dlp-rules`, `POST /admin/dlp-rules/test`, `/admin/dlp-incidents`, `DELETE /admin/dlp-incidents` (admin UI: `/admin/ui/dlp`). MCP tools: `list_dlp_rules`, `show_dlp_rule`, `create_dlp_rule`, `update_dlp_rule`, `delete_dlp_rule`, `test_dlp`, `list_dlp_incidents`, `show_dlp_incident`, `purge_dlp_incidents`.

---

## 3. Envelope Journaling (`[MS-XJRNL]`)

Compliance journaling creates an archival envelope report compliant with `[MS-XJRNL]` (`X-MS-Journal-Report` header and `message/rfc822` encapsulated original message) whenever traffic matches a rule's `scope_type` (`global`, `org`, `domain`), `journal_scope` (`all`, `internal`, `external`), and optional `recipient_filter`.

- Self-loop guard: Rules prevent setting `journal_email` equal to `recipient_filter` to avoid archival amplification loops.
- Admin UI: `/admin/ui/journaling`.
- REST: `GET`/`POST /admin/journal-rules`, `GET`/`PUT`/`DELETE /admin/journal-rules/{id}`.
- CLI: `list-journal-rules`, `show-journal-rule`, `create-journal-rule`, `update-journal-rule`, `delete-journal-rule`.
- MCP: `list_journal_rules`, `show_journal_rule`, `create_journal_rule`, `update_journal_rule`, `delete_journal_rule`.

---

## 4. Litigation Hold & Recoverable Items (`[MS-OXWSEDISC]`)

When a user, domain, or organization is placed under **Litigation Hold**, hermEX prevents permanent destruction of mailbox items:

- **Soft deletes & hard deletes**: Moving items out of Deleted Items or issuing EWS `HardDelete` / IMAP `EXPUNGE` moves items into **Recoverable Items**: `Deletions`, `DiscoveryHolds`, and `Purges`.
- **Copy-on-Write (`Versions`)**: Modifying an item (e.g., via EWS `UpdateItem`) under an active hold snapshots the pre-edit state into the `Versions` folder before updating the live message.
- **Account deletion & archive purge protection**: Active holds reject `purge-user-archive` and destructive mailbox purges (`ErrLitigationHoldActive`).

```bash
# Place a 365-day user hold and verify effective status
hermex-admin create-litigation-hold user alice@example.com "Matter #2026-14"
hermex-admin check-litigation-hold alice@example.com

# List and export recoverable/purged items from a single mailbox (Discovery role required)
hermex-admin list-held-items alice@example.com 50
hermex-admin export-held-item alice@example.com 42 /tmp/held-42.eml
```

REST endpoints: `/admin/litigation-holds`, `GET /admin/litigation-holds/check?email=...`, `GET /admin/ediscovery/{email}/items`, `GET /admin/ediscovery/{email}/items/{mid}/export`. MCP tools: `list_litigation_holds`, `show_litigation_hold`, `create_litigation_hold`, `update_litigation_hold`, `delete_litigation_hold`, `check_litigation_hold`, `list_held_items`, `export_held_item`.

:::warning Separation of Duties on Content Export
Read-only roles such as `SystemAdminRO` and `DomainAdminRO` are intentionally denied (`403 Forbidden`) when listing held items, previewing eDiscovery items, or exporting legal content. Only `SystemAdmin` and `DiscoveryManagement` can access eDiscovery case contents and legal exports.
:::

---

## 5. Multi-Mailbox eDiscovery Cases, KQL Search & Legal Export

For multi-custodian investigations across primary mailboxes, In-Place Online Archives, Public Folders, and Recoverable Items (`[MS-OXWSEDISC]`, `[MS-KQL]`, `[MS-PST]`), use **eDiscovery Cases** (`/admin/ui/ediscovery`):

1. **Case & Custodians**: Create an investigation case (`POST /admin/ediscovery/cases`) and attach custodians (`user`, `domain`, `org`, `public_folder`, or `all`).
2. **Query-Based In-Place Hold**: Bind a KQL filter (`POST /admin/ediscovery/cases/{id}/holds`) with `item_hold_period_days` so only matching items are retained in `DiscoveryHolds` and `Versions`.
3. **KQL Validation (`[MS-KQL]`)**: Validate search syntax before dispatching jobs (`POST /admin/ediscovery/validate-kql`, supports `subject:`, `from:`, `to:`, `cc:`, `body:`, `sent:`, `received:`, `hasattachment:`, `kind:`, boolean `AND`/`OR`/`NOT`, and quoted phrases).
4. **Distributed Multi-Pod Search**: Launches background queries across local and remote backend pods (`POST /admin/ediscovery/cases/{id}/searches`), optionally covering `include_primary`, `include_archive`, `include_public_folders`, `include_recoverable`, `include_versions`, `estimate_only`, and `deduplicate`.
5. **Chain-of-Custody Legal Export**: Packages search results as `zip_eml`, `pst_per_mailbox`, or `pst_merged` (`POST /admin/ediscovery/cases/{id}/exports`). Every export package includes a `SHA-256` manifest (RFC 6234) recording item hashes, source custodian mailbox, folder path, and timestamps (`GET /admin/ediscovery/exports/{id}/manifest`, `GET /admin/ediscovery/exports/{id}/download`).

```bash
# CLI workflow for an investigation
hermex-admin ediscovery-cases create "Project Helios" HELIOS-2026
hermex-admin ediscovery-custodians add 1 user alice@example.com
hermex-admin ediscovery-validate-kql 'subject:"Acquisition" AND from:alice@example.com'
hermex-admin ediscovery-holds create '{"case_id":1,"name":"Helios Hold","query":"Acquisition","targets":[{"target_type":"user","target_label":"alice@example.com"}]}'
hermex-admin ediscovery-search run 1 "Helios Sweep" "Acquisition"
hermex-admin ediscovery-export create 1 1 "Helios Package" zip_eml
hermex-admin ediscovery-export manifest 1
hermex-admin ediscovery-export download 1 /root/helios-export.zip
```

MCP tools: `list_ediscovery_cases`, `show_ediscovery_case`, `create_ediscovery_case`, `update_ediscovery_case`, `set_ediscovery_case_status`, `delete_ediscovery_case`, `list_ediscovery_custodians`, `add_ediscovery_custodian`, `remove_ediscovery_custodian`, `list_ediscovery_holds`, `create_ediscovery_hold`, `update_ediscovery_hold`, `delete_ediscovery_hold`, `validate_kql`, `list_ediscovery_searches`, `show_ediscovery_search`, `run_ediscovery_search`, `cancel_ediscovery_search`, `delete_ediscovery_search`, `preview_ediscovery_item`, `list_ediscovery_exports`, `show_ediscovery_export`, `show_ediscovery_export_manifest`, `create_ediscovery_export`, `delete_ediscovery_export`, `show_ediscovery_settings`, `set_ediscovery_settings`.

---

## 6. MRM Retention Policies & In-Place Online Archive (`[MS-OXWSURPT]`, `[MS-OXWSARCH]`)

Managed Folder Assistant (`internal/mrm`) evaluates Retention Tags and moves aged items automatically across user mailboxes or purges expired data.

### Tag Types & Actions

- **Tag Types**: Default Policy Tag (`All`), Retention Policy Tags (`Inbox`, `SentItems`, `DeletedItems`, `Drafts`, `JunkEmail`, `Calendar`, `Contacts`, `Tasks`, `Notes`, `Journal`, `Outbox`, `Archive`, `RecoverableItems`), `Personal` tags (user-selectable), and `Category` tags (`category_name`).
- **Actions**: `MoveToArchive`, `MoveToDeletedItems`, `DeleteAndAllowRecovery`, `PermanentlyDelete`, `MarkAsPastRetentionLimit`, `None`.

### Online Archive Across Protocols

When an administrator enables a user's secondary In-Place Online Archive store (`POST /admin/users/{email}/archive/enable`):

- **Autodiscover (POX & SOAP)**: Advertises `<AlternateMailboxes><AlternateMailbox><Type>Archive</Type>...` so Outlook attaches the archive store automatically.
- **EWS**: Supports `GetUserRetentionPolicyTags`, `archivemsgfolderroot`, and `ArchiveItem`.
- **IMAP**: Exposes `"Online Archive/"` via `NAMESPACE`, `LIST`, `GETQUOTAROOT`, and `COPY`.
- **JMAP**: Exposes a secondary account alongside the primary account with `Quota/get` and cross-account `Email/copy`.
- **MAPI/HTTP**: Resolves archive ESSDN (`/cn=archive-<guid>`) in `RopLogon`.
- **Webmail API**: `/api/v1/archive/status`, `/api/v1/mail/move-to-archive`, `/api/v1/mail/restore-from-archive`, `/api/v1/retention/tags`, `PUT /api/v1/folders/{folder}/retention`, `PUT /api/v1/mail/{id}/retention`.

```bash
hermex-admin enable-user-archive alice@example.com --name="Online Archive" --quota-kb=2097152
hermex-admin create-retention-tag '{"name":"Archive 90d","tag_type":"Personal","retention_days":90,"action":"MoveToArchive","is_visible":true}'
hermex-admin create-retention-policy '{"name":"Standard Corporate","tag_ids":[1]}'
hermex-admin set-domain-retention-policy example.com 1
hermex-admin mrm-settings --enabled=on --interval=60 --batch=500 --dry-run=off
hermex-admin mrm-run
```

REST endpoints under `/admin/mrm/tags`, `/admin/mrm/policies`, `/admin/mrm/settings`, `/admin/mrm/run`, `/admin/mrm/runs`, `/admin/domains/{domainID}/retention-policy`, `/admin/users/{email}/retention`, `/admin/users/{email}/archive/*`, and `/admin/ui/mrm`.

---

## 7. Tamper-Evident Audit Trail

Every administrative action across Web UI, REST API, CLI (`audit_events`), and MCP (`tools/call`) is appended to an immutable **SHA-256 hash chain** in MariaDB (`audit_events`). Each row hashes its canonical payload plus `prev_hash`, detecting deleted, reordered, or altered historical records.

| Action | HTTP Endpoint | CLI (`hermex-admin`) | MCP Tool |
|---|---|---|---|
| Filter & inspect audit events | `GET /admin/audit`, `GET /admin/audit/{id}` | `audit-list --actor=... --category=...` | `list_audit_events`, `show_audit_event` |
| Verify cryptographic hash chain | `GET /admin/audit/verify` | `audit-verify` | `verify_audit_chain` |
| Export JSON / NDJSON / CSV | `GET /admin/audit/export?format=ndjson` | `audit-export --format=ndjson --output=...` | `export_audit_events` |
| Configure retention (days) | `GET`/`PUT /admin/audit/settings` | `set-audit-retention <days>` | `set_audit_retention` |

Dedicated `AuditReader` accounts can query, export, and cryptographically verify `audit_events` without holding configuration write rights (`PUT /admin/audit/settings` returns `403 Forbidden`).
