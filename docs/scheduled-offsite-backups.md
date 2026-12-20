---
id: scheduled-offsite-backups
title: Scheduled & Off-Site Backups (S3, SFTP, Encryption & Disaster Recovery)
sidebar_label: Scheduled & Off-Site Backups
sidebar_position: 12
description: Configure scheduled MariaDB and live mailbox backups with S3, SFTP, or local storage targets, client-side AES-256-GCM encryption, GFS retention pruning, Prometheus/Alert monitoring, and point-in-time restore.
keywords: [hermEX backup, S3 backup, SFTP backup, off-site backup, AES-256-GCM, GFS retention, disaster recovery, restore-mail, restore-db]
---

# Scheduled & Off-Site Backups

hermEX includes a built-in control plane for automated, live-safe backups to **S3-compatible object storage** (AWS S3, Cloudflare R2, MinIO, Garage, Backblaze B2, Wasabi, Ceph RGW), **SSH SFTP servers** with pinned host keys, or **local/mounted filesystems**, paired with **optional client-side chunked AES-256-GCM encryption**, **GFS or count/age retention pruning**, **remote integrity verification**, and **consistent disaster-recovery restore commands**.

---

## Architecture & Consistency Guarantees

| Component                           | How It Is Backed Up                                                                                                                                                    | Live-Safe? | Notes                                                                                                                                         |
|-------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------|------------|-----------------------------------------------------------------------------------------------------------------------------------------------|
| **MariaDB Directory (`email`)**     | Uses `mariadb-dump` / `mysqldump` when present, or a built-in pure-Go `REPEATABLE READ` + `START TRANSACTION WITH CONSISTENT SNAPSHOT` dumper in distroless containers | Yes        | `system_logs` data is excluded by default (schema preserved); enable `include_logs` per policy if needed                                      |
| **User Mailboxes & Public Folders** | `(*objectstore.Store).Backup` snapshots `imapindex.sqlite3` then `objects.sqlite3` with `VACUUM INTO`, followed by `cid/`                                              | Yes        | Never pauses mail delivery or IMAP/ActiveSync; skips regenerable `eml/` cache to halve archive size                                           |
| **Multi-Pod Clusters**              | Local node mailboxes + streamed `.tar.gz` snapshots from remote pods over the signed internal pod bridge                                                               | Yes        | Works seamlessly whether single-node or multi-pod                                                                                             |
| **Configuration & `key_secret`**    | **Never embedded inside backup archives**                                                                                                                              | N/A        | MariaDB wraps DKIM/TLS/SSO/backup secrets using `key_secret` from `config.json`. Keep an offline copy of `/etc/hermex/config.json` separately |

### Client-Side Archive Encryption (`HERMEXENC1`)

When **Client-side AES-256-GCM encryption** is enabled on a target:

- Archives are written inside a chunked `AEAD_AES_256_GCM` stream (RFC 5116) with 1 MiB chunks.
- Key derivation uses **Argon2id** (RFC 9106: `t=3`, `m=64 MiB`, `p=4`) with a random 16-byte salt followed by **HKDF-SHA256** (RFC 5869).
- Every chunk authenticates `(HERMEXENC1 || finalFlag || uint64_be(chunkIndex))` in Additional Authenticated Data (AAD), rejecting truncation, reordering, wrong passphrases, or trailing garbage.
- Each uploaded object (`<policy-slug>/<timestamp>-<run_id>.tar.zst[.enc]`) is accompanied by a `<object_key>.manifest.json` file recording scope, codec, byte length, and the artifact `SHA-256` digest.

---

## Storage Target Examples

### 1. Amazon S3 (Virtual-Hosted Style + KMS or AES256 SSE)

Recommended minimal IAM policy scoped strictly to one bucket/prefix:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
      "Resource": "arn:aws:s3:::hermex-prod-backups"
    },
    {
      "Effect": "Allow",
      "Action": ["s3:PutObject", "s3:GetObject", "s3:DeleteObject", "s3:AbortMultipartUpload"],
      "Resource": "arn:aws:s3:::hermex-prod-backups/hermex/*"
    }
  ]
}
```

Create and verify via CLI:

```bash
hermex-admin --config /etc/hermex/config.json backup-targets create \
  --name=aws-eu-central \
  --kind=s3 \
  --s3-endpoint=https://s3.eu-central-1.amazonaws.com \
  --s3-region=eu-central-1 \
  --s3-bucket=hermex-prod-backups \
  --s3-prefix=hermex \
  --s3-access-key='<AWS_ACCESS_KEY_ID>' \
  --s3-secret-key='<AWS_SECRET_ACCESS_KEY>' \
  --s3-sse=AES256 \
  --encrypt-enabled=true \
  --encrypt-passphrase='REPLACE-WITH-LONG-OFFSITE-PASSPHRASE'

hermex-admin --config /etc/hermex/config.json backup-targets test 1
```

### 2. Cloudflare R2 / Backblaze B2 (S3-Compatible)

- **Cloudflare R2**: Use `--s3-endpoint=https://<ACCOUNT_ID>.r2.cloudflarestorage.com`, `--s3-region=auto`, `--s3-path-style=true`.
- **Backblaze B2**: Use `--s3-endpoint=https://s3.us-west-004.backblazeb2.com`, `--s3-region=us-west-004`.

### 3. MinIO or Garage on Private LAN / Docker (`allow_internal`)

Private/loopback endpoints are blocked by SSRF protection by default. Enable `--allow-internal=true` and `--s3-path-style=true` only for trusted private S3 gateways:

```bash
hermex-admin --config /etc/hermex/config.json backup-targets create \
  --name=lan-minio \
  --kind=s3 \
  --s3-endpoint=http://10.0.10.20:9000 \
  --s3-region=us-east-1 \
  --s3-bucket=mail-backups \
  --s3-path-style=true \
  --allow-internal=true \
  --s3-access-key=minioadmin \
  --s3-secret-key=STRONG_MINIO_SECRET \
  --encrypt-enabled=true \
  --encrypt-passphrase='REPLACE-WITH-LONG-OFFSITE-PASSPHRASE'
```

### 4. Off-Site SFTP Over SSH (Pinned Host Key Required)

hermEX enforces strict SSH host key pinning per RFC 4251 §4.1. Fetch the remote server's public key first with `ssh-keyscan`:

```bash
HOST_KEY=$(ssh-keyscan -t ed25519 backup.partner.example | awk '{print $2 " " $3}')

hermex-admin --config /etc/hermex/config.json backup-targets create \
  --name=offsite-sftp \
  --kind=sftp \
  --sftp-host=backup.partner.example \
  --sftp-port=22 \
  --sftp-user=hermexbackup \
  --sftp-path=/srv/backups/hermex \
  --sftp-host-key="$HOST_KEY" \
  --sftp-private-key="$(cat /root/.ssh/backup_ed25519)" \
  --encrypt-enabled=true \
  --encrypt-passphrase='REPLACE-WITH-LONG-OFFSITE-PASSPHRASE'
```

### 5. Local / Mounted NFS / CIFS Directory

```bash
hermex-admin --config /etc/hermex/config.json backup-targets create \
  --name=nas-mount \
  --kind=local \
  --local-path=/mnt/nas/hermex-backups
```

---

## Scheduled Policies, Cron & GFS Retention

Policies support three scopes (`db`, `mail`, `full`), two codecs (`zstd`, `gzip`), four schedule presets (`hourly`, `daily`, `weekly`, `custom` with 5-field POSIX cron and any IANA timezone), and two retention modes (`count_days` or `gfs`).

- **Cluster Leader Coordination**: In multi-pod deployments, the background backup scheduler acquires the MariaDB advisory lock `hermex_backup_scheduler` (`TryLock`) every 30 seconds so only one pod executes a due policy.
- **Last-Backup Protection**: Both `count_days` and `gfs` pruning never delete the most recent successful backup run, even if its age exceeds retention bounds.

### Example: Nightly Full Encrypted Backup with GFS Retention

```bash
hermex-admin --config /etc/hermex/config.json backup-policies create \
  --name=nightly-full \
  --target-id=1 \
  --scope=full \
  --include-logs=false \
  --compression=zstd \
  --preset=custom \
  --cron="30 2 * * *" \
  --timezone=Europe/Istanbul \
  --retention-mode=gfs \
  --gfs-daily=7 \
  --gfs-weekly=4 \
  --gfs-monthly=6 \
  --enabled=true

# Run immediately and verify the uploaded artifact end-to-end
hermex-admin --config /etc/hermex/config.json backup-policies run 1
hermex-admin --config /etc/hermex/config.json backup-runs verify 1
```

---

## Prometheus Metrics & Alert Rules

When **Observability & Alerts** is enabled, `GET /admin/metrics` exposes:

- `hermex_backup_targets_enabled`
- `hermex_backup_policies_enabled`
- `hermex_backup_last_success_timestamp_seconds`
- `hermex_backup_last_status` (`1` = succeeded/pruned/idle, `0` = failed)
- `hermex_backup_last_size_bytes`
- `hermex_backup_drill_last_timestamp_seconds`
- `hermex_backup_drill_last_status` (`1` = passed/idle, `0` = failed)
- `hermex_backup_drill_last_duration_seconds`

Create built-in alert rules directly for backup failures, restore drill failures, or stale backups:

```bash
hermex-admin --config /etc/hermex/config.json create-alert-rule \
  --name="Backup Failed" \
  --metric=backup_failures_recent \
  --operator=gte \
  --threshold=1 \
  --window-sec=3600 \
  --severity=critical

hermex-admin --config /etc/hermex/config.json create-alert-rule \
  --name="Restore Drill Failed" \
  --metric=backup_drill_failures_recent \
  --operator=gte \
  --threshold=1 \
  --window-sec=86400 \
  --severity=critical

hermex-admin --config /etc/hermex/config.json create-alert-rule \
  --name="No Successful Backup In 36h" \
  --metric=backup_last_success_age_hours \
  --operator=gt \
  --threshold=36 \
  --window-sec=300 \
  --severity=warning
```

---

## Automated Restore Drills & Item-Level Restore

Each backup policy supports a `drill_mode` setting (`disabled`, `after_backup`, `weekly`, `monthly`):

- **Isolated SQL Dump Verification**: Parses `db/email.sql` read-only in a temporary directory without touching live MariaDB, checking quote balance, clean EOF, core tables (`domains`, `users`, `schema_migrations`), table count, and inserted row count.
- **Isolated Mailbox Restore Verification**: Extracts every mailbox snapshot (including nested `mail/pod-*.tar.gz` archives from multi-pod clusters), runs `objectstore.Restore` into a throwaway directory, checks integrity with `CheckMailbox`, counts folders/mail/calendar items, and runs a sample `oxcmail.Export`. All temporary files are deleted immediately after each check.
- **Cluster Leader Coordination**: Scheduled `weekly`/`monthly` drills run under the MariaDB advisory lock `hermex_backup_drill`.

```bash
# Enable post-backup restore drills on a policy
hermex-admin --config /etc/hermex/config.json backup-policies update 1 --drill-mode=after_backup

# Run or inspect restore drills manually
hermex-admin --config /etc/hermex/config.json backup-drills run 4
hermex-admin --config /etc/hermex/config.json backup-drills list --policy-id=1
hermex-admin --config /etc/hermex/config.json backup-drills show 1
```

### Granular Item & Folder Restore

Browse mail, calendar, contact, task, and note items inside any backup run and restore selectively into either a recovery folder (default, keeping proper `IPF.Appointment`/`IPF.Contact`/`IPF.Task`/`IPF.StickyNote` classes under the matching root folder) or the original folder, with optional duplicate skipping and cross-pod RPC delivery:

```bash
# List mailboxes inside run #4 and browse calendar items
hermex-admin --config /etc/hermex/config.json backup-browse 4
hermex-admin --config /etc/hermex/config.json backup-browse 4 --mailbox=alice@example.com --kind=calendar --q=Board

# Restore selected items into a recovery folder (skip duplicates)
hermex-admin --config /etc/hermex/config.json restore-item \
  --run-id=4 \
  --source-mailbox=alice@example.com \
  --target-mailbox=alice@example.com \
  --mode=items \
  --message-ids=42,57 \
  --destination-mode=recovery_folder \
  --destination-folder="Restored 2026-12-20" \
  --skip-duplicates=true

# Restore a folder subtree directly from a local archive
hermex-admin --config /etc/hermex/config.json restore-item \
  --archive=/tmp/restore.tar.zst \
  --source-mailbox=alice@example.com \
  --mode=folder \
  --folder-id=256 \
  --include-subfolders=true \
  --destination-mode=original_folder

# Audit item-level restore history
hermex-admin --config /etc/hermex/config.json backup-restores list --run-id=4
```

Named properties (`propid >= 0x8000`) are remapped by namespace/GUID/LID/name during import so calendar appointments, contacts, tasks, and custom internet headers remain intact even across different mailbox stores.

---

## Admin UI & MCP Tools

- **Admin Panel**: Navigate to **System -> Backups** (`/admin/ui/backups`) to create/test storage targets, manage scheduled policies and `drill_mode`, trigger immediate runs and isolated restore drills, browse archive items/folders, run item-level restores, and review audit logs. Secret fields are always masked on read and preserved unless explicitly cleared.
- **MCP Control Plane** (`BackupOperator` / `SystemAdmin` / `SystemAdminRO`): `list_backup_targets`, `create_backup_target`, `update_backup_target`, `delete_backup_target`, `test_backup_target`, `list_backup_objects`, `delete_backup_object`, `list_backup_policies`, `create_backup_policy`, `update_backup_policy`, `delete_backup_policy`, `run_backup_policy`, `list_backup_runs`, `verify_backup_run`, `list_backup_drills`, `show_backup_drill`, `run_backup_drill`, `list_backup_run_mailboxes`, `browse_backup_run`, `restore_backup_items`, and `list_backup_item_restores`.

---

## Disaster Recovery & Restore Runbook

Follow this sequence to restore a server or individual mailbox safely:

1. **Restore `/etc/hermex/config.json` first** from your offline secret backup (required so `key_secret` matches wrapped database secrets).
2. **Download and decrypt** (if client-side encryption was enabled) from the remote target:

```bash
hermex-admin --config /etc/hermex/config.json backup-targets objects 1
hermex-admin --config /etc/hermex/config.json backup-download 1 \
  nightly-full/20261206T023000Z-4.tar.zst.enc \
  /tmp/restore.tar.zst.enc

hermex-admin --config /etc/hermex/config.json backup-decrypt \
  /tmp/restore.tar.zst.enc /tmp/restore.tar.zst \
  --passphrase='REPLACE-WITH-LONG-OFFSITE-PASSPHRASE'
```

3. **Stop mail services** before overwriting live MariaDB tables or mailbox files.
4. **Restore MariaDB directory**:

```bash
hermex-admin --config /etc/hermex/config.json restore-db /tmp/restore.tar.zst --confirm
hermex-admin --config /etc/hermex/config.json rebuild-oab
```

   Running `rebuild-oab` after directory restoration keeps Offline Address Book snapshots aligned with restored directory entries per `[MS-OXOABK]`.

5. **Restore mailbox store(s)**:

```bash
hermex-admin --config /etc/hermex/config.json restore-mail alice@example.com /tmp/restore.tar.zst
```

   `restore-mail` validates both source and restored stores via `CheckMailbox`, holds an exclusive advisory lock (`ErrMailboxBusy` if a daemon still holds the mailbox open), rotates `cfgMailboxGUID` / `cfgMappingSignature` while recording prior GUIDs in `replguidmap` per `[MS-OXCSTOR] §3.2.3`, and increments IMAP `UIDVALIDITY` across every folder per RFC 3501 §2.3.1.1 so Outlook and IMAP clients resynchronize cleanly.

6. **Start services** and remove temporary `/tmp/restore.*` files.
