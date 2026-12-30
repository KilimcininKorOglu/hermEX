---
id: migration-guide
title: Mailbox & Cloud Migration Guide
sidebar_label: Migration Guide
sidebar_position: 14
description: Migrate mailboxes, calendars, contacts, tasks, permissions, and shared folders from Microsoft 365 Graph, Exchange Server EWS, Google Workspace, IMAP XOAUTH2, PST, MBOX, vCard, CSV, or between cluster pods in hermEX.
keywords: [hermEX migration, Microsoft 365 Graph, Exchange EWS, Google Workspace, IMAP XOAUTH2, PST import, MBOX, vCard, delta sync, pod move]
---

# Mailbox & Cloud Migration Guide

hermEX includes a built-in, crash-safe migration engine (`internal/migrateops`) that transfers mailboxes from legacy IMAP servers, Microsoft 365, on-premises Exchange, Google Workspace, archive files (`.pst`, `.mbox`, `.vcf`), bulk CSV files, and between pods in a multi-node cluster.

---

## 1. Migration Methods Overview

| Source / Mode                  | Protocols & Standards                                                        | What Migrates                                                                | Incremental Sync & Cutover                     |
|--------------------------------|------------------------------------------------------------------------------|------------------------------------------------------------------------------|------------------------------------------------|
| **Microsoft 365 Graph**        | Graph REST API v1.0, OAuth2 Client Credentials (RFC 6749)                    | Mail folders, messages, calendars, contacts, tasks                           | Delta tokens + scheduled/manual cutover        |
| **Exchange Server EWS**        | `[MS-OXWSSYNC]` (`SyncFolderHierarchy`/`SyncFolderItems`), NTLM/Basic/OAuth2 | Mail, calendars, contacts, tasks, delegate/folder ACLs                       | Watermark `SyncState` + cutover                |
| **Google Workspace**           | Gmail/Calendar/People/Tasks REST APIs, Service Account JWT (RFC 7523)        | Labels/folders, mail, calendars, contacts, tasks                             | History/syncToken delta + cutover              |
| **IMAP (`XOAUTH2` & Basic)**   | IMAP4rev1/rev2 (`IDLE`/UIDVALIDITY), SASL `XOAUTH2` (RFC 7628)               | Folders, messages, flags (`\Seen`, `\Flagged`, `\Answered`)                  | `UIDVALIDITY` + `UIDNEXT` delta sync           |
| **PST / MBOX / vCard**         | Unicode/ANSI `[MS-PST]`, RFC 4155 MBOXRD, RFC 6350 vCard                     | Messages, calendars, contacts, tasks (from PST)                              | One-shot import/export (`--dry-run` supported) |
| **Bulk CSV**                   | RFC 4180 CSV                                                                 | Provision users/quotas/maildirs & domain aliases                             | Atomic row validation (`--dry-run`)            |
| **Live Pod Move (`pod_move`)** | Signed internal Pod-Bridge streaming                                         | Entire user `objectstore` (`objects.sqlite3`, `cid/`) + `homeserver` cutover | Zero-downtime staged cutover                   |

---

## 2. Reusable Cloud & IMAP Endpoints (`migration-endpoints`)

Before launching cloud or `XOAUTH2` migrations, define a reusable **Migration Endpoint** profile (`m365_graph`, `exchange_ews`, `google_workspace`, or `imap_xoauth2`).

- **Security controls**: Endpoint URLs pass strict SSRF checks (unless trusted internal access is explicitly configured), OAuth secrets and private keys are AES-GCM wrapped at rest using `key_secret`, and read responses always redact raw secrets (`secret_set: true`).
- **Pre-flight connectivity check**: Run `POST /admin/migration-endpoints/{id}/test` (`test-migration-endpoint <id>`) to validate OAuth token acquisition and remote reachability before starting a batch.

```bash
# Microsoft 365 Graph endpoint
hermex-admin create-migration-endpoint \
  --name="Contoso M365" \
  --provider=m365_graph \
  --tenant-id="00000000-0000-0000-0000-000000000000" \
  --client-id="11111111-1111-1111-1111-111111111111" \
  --client-secret="REPLACE-WITH-APP-SECRET"

# Exchange EWS endpoint
hermex-admin create-migration-endpoint \
  --name="Legacy Exchange 2019" \
  --provider=exchange_ews \
  --server-url="https://mail.legacy.example/EWS/Exchange.asmx" \
  --username="DOMAIN\\migadmin" \
  --password="REPLACE-WITH-PASSWORD"

# Google Workspace domain-wide delegation endpoint
hermex-admin create-migration-endpoint \
  --name="GWS Migration" \
  --provider=google_workspace \
  --service-account-json=@/root/gws-service-account.json \
  --subject-admin="admin@legacy.example"

# Test endpoint connectivity and credentials
hermex-admin test-migration-endpoint 1
```

REST endpoints: `/admin/migration-endpoints`, `/admin/migration-endpoints/{id}`, `POST /admin/migration-endpoints/{id}/test`. MCP tools: `list_migration_endpoints`, `show_migration_endpoint`, `create_migration_endpoint`, `update_migration_endpoint`, `delete_migration_endpoint`, `test_migration_endpoint`.

---

## 3. Single-Mailbox Jobs & Multi-User Batches (Delta Sync + Cutover)

### One-Shot IMAP Migration (Password or `XOAUTH2`)

```bash
# Password-based IMAP migration
hermex-admin start-imap-migration \
  --email=alice@example.com \
  --host=imap.legacy.example --port=993 --tls=ssl \
  --user=alice --password='LegacyPassword!' \
  --skip-dedup=false

# Live job inspection and control
hermex-admin list-migrations
hermex-admin show-migration 1
hermex-admin cancel-migration 1
hermex-admin resume-migration 1
```

Or via REST `POST /admin/migrations/imap` (supports `auth_mode: "xoauth2"` with `access_token`, `refresh_token`, `token_url`, `client_id`, `client_secret`, and `sync_interval_minutes`).

### Multi-User Cloud Batches

Create coordinated multi-mailbox migration batches in `/admin/ui/migration` or via CLI/REST/MCP:

1. **Create & Start Batch**: Pass `--map=source_user:target_email` pairs (or upload JSON mappings), `--sync-interval=<minutes>` for background delta passes, and optional item scope flags.
2. **Trigger Immediate Delta Sync**: Run `trigger-migration-batch-delta <batch-id>` (`POST /admin/migration-batches/{id}/delta`) to pull newly arrived messages, calendar changes, and contacts since the last watermark.
3. **Pause / Resume / Cancel**: Use `pause-migration-batch`, `resume-migration-batch`, and `cancel-migration-batch` without losing already-synced watermarks.
4. **Final Cutover**: After switching MX DNS records or routing, execute `trigger-migration-batch-cutover <batch-id>` (`POST /admin/migration-batches/{id}/cutover`) to run the final delta sweep and mark the batch completed.

CLI commands: `start-cloud-migration`, `list-migration-batches`, `show-migration-batch`, `create-migration-batch`, `trigger-migration-delta`, `trigger-migration-cutover`, `trigger-migration-batch-delta`, `trigger-migration-batch-cutover`, `pause-migration-batch`, `resume-migration-batch`, `cancel-migration-batch`, `delete-migration-batch`.

---

## 4. Archive Imports/Exports & Bulk CSV Provisioning

### PST, MBOX & vCard

Administrators can import or export archives across REST, CLI, Admin UI (`/admin/ui/migration`), and MCP. End users can also export/import their own `.mbox` or `.pst` archives directly from Webmail (`GET /api/v1/mail/export-archive?format=mbox|pst` and `POST /api/v1/mail/import-archive` with `dry_run=1` preview).

```bash
# Export and import MBOX (RFC 4155 MBOXRD)
hermex-admin export-mbox alice@example.com /tmp/alice.mbox --folder=INBOX
hermex-admin import-mbox alice@example.com /tmp/alice.mbox --dry-run
hermex-admin import-mbox alice@example.com /tmp/alice.mbox

# Export and import Unicode MS-PST
hermex-admin export-pst alice@example.com /tmp/alice.pst
hermex-admin import-pst alice@example.com /tmp/alice.pst

# Export and import Contacts (vCard 3.0/4.0 or Outlook CSV)
hermex-admin export-contacts alice@example.com /tmp/alice-contacts.vcf --format=vcf --version=4.0
hermex-admin import-contacts alice@example.com /tmp/alice-contacts.vcf --duplicate-policy=skip
```

### Bulk Users & Aliases (RFC 4180 CSV)

- `bulk_users.csv` columns: `email,password,display_name,quota_mb`
- `bulk_aliases.csv` columns: `alias,main`

```bash
hermex-admin bulk-create-users /root/bulk_users.csv --dry-run
hermex-admin bulk-create-users /root/bulk_users.csv
hermex-admin bulk-create-aliases /root/bulk_aliases.csv
```

---

## 5. Live Cross-Pod Mailbox Move (`pod_move`)

In multi-node hermEX clusters (`Pod 0`, `Pod 1`, ...), administrators can move a populated mailbox between active backend pods without pausing user traffic or losing UIDVALIDITY:

```bash
# Move alice@example.com to node ID 1 via CLI
hermex-admin move-mailbox alice@example.com --target-node=1
```

Or via REST (`POST /admin/migrations/pod-move`) / MCP (`move_mailbox`):

```json
{
  "email": "alice@example.com",
  "target_node": 1,
  "keep_source": false
}
```

How `pod_move` works:
1. Validates the target pod exists, is enabled in `servers`, differs from the mailbox's current `homeserver`, and has no concurrent active `pod_move` (`409 Conflict` otherwise).
2. Streams consistent SQLite + `cid/` content snapshots across the signed internal Pod-Bridge (`/_internal/cluster/pod/admin/mailbox-move-stage`).
3. Performs an atomic delta pass, updates `users.homeserver` in MariaDB, and optionally deletes the source pod directory (`keep_source: false`). All 14 daemons immediately pick up the new `homeserver` dynamically without restart.

---

## 6. Post-Migration Shadow Parity Verification (`hermex-admin migrate verify`)

Before cutting over MX or retiring a legacy mail server, verify that the target hermEX mailbox matches the source across normalized folder structure, message counts, total size (with optional byte or percentage tolerance), `Message-ID` sets, and canonical message digests (`Message-ID`, `Subject`, `From`, UTC `Date`, and optional normalized body/attachment hash in `--deep` mode).

Supported verification sources: `imap` (password, `XOAUTH2`, `OAUTHBEARER`), `m365_graph`, `google_workspace`, and `pst`. All verification runs are read-only and persisted in `migration_verifications`.

```bash
# Verify a PST archive against a migrated mailbox (exit 0=pass, 1=drift, 2=error)
hermex-admin migrate verify \
  --email=alice@example.com \
  --pst-file=/tmp/alice.pst \
  --deep \
  --size-tolerance-pct=5

# Verify using a saved migration endpoint (IMAP, Microsoft Graph, or Google Workspace)
hermex-admin migrate verify \
  --email=alice@example.com \
  --endpoint-id=1 \
  --source-user=alice@legacy.example \
  --deep \
  --json
```

- **Admin Panel**: Run verifications and review or delete saved reports on `/admin/ui/migration`.
- **REST API**: `POST /admin/migrations/verify` (JSON for IMAP/Graph/Google or `multipart/form-data` `file` upload for PST; server-side `pst_path` is rejected over HTTP), `GET /admin/migrations/verifications`, `GET /admin/migrations/verifications/{id}`, `DELETE /admin/migrations/verifications/{id}`.
- **MCP**: `verify_migration`, `list_migration_verifications`, `show_migration_verification`, `delete_migration_verification`.
- **Multi-Pod**: When the target mailbox resides on a remote cluster pod, verification reads a signed read-only snapshot via Pod-Bridge (`/_internal/cluster/pod/admin/migration-snapshot`).

---

## 7. Global Migration Limits

Configure maximum archive upload size (`MaxUploadBytes`), concurrent migration worker count, and IMAP batch sizing from **System -> Limits -> Migration** (`/admin/ui/limits`), `PUT /admin/migration-settings`, `hermex-admin set-migration-settings`, or MCP `set_migration_settings`.
