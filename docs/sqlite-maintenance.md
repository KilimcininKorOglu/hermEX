---
title: Scheduled SQLite Integrity & WAL Maintenance
sidebar_label: SQLite Maintenance
---

# Scheduled SQLite Integrity & WAL Maintenance

hermEX stores each mailbox inside two SQLite WAL databases (`objects.sqlite3` and `imapindex.sqlite3`). Operators can run and schedule non-destructive integrity checks, FTS5 search index verification, and WAL checkpoint maintenance across single-node and multi-pod deployments.

## Safe Defaults & Non-Destructive Policy

- **Read-only inspection first**: Every run executes `PRAGMA integrity_check` over both SQLite databases, verifies cross-table consistency (`orphan-index-row`, `missing-index-row`), optionally validates referenced `cid` content files, and runs SQLite FTS5 `integrity-check` against `message_fts` when present.
- **WAL checkpoint modes**:
  - `passive` (default): runs `PRAGMA wal_checkpoint(PASSIVE)` online without blocking active mail readers or writers.
  - `truncate`: takes an exclusive mailbox lock and runs `PRAGMA wal_checkpoint(TRUNCATE)`; busy mailboxes are skipped and counted under `mailboxes_busy`.
  - `off`: skips WAL checkpointing.
- **Optional safe repairs**: `auto_repair` reconciles orphan or missing IMAP index rows (`RepairMailbox`), `auto_rebuild_fts` rebuilds corrupt FTS5 indexes under an exclusive lock (`RebuildSearchIndex`), and `fts_optimize` runs FTS5 `optimize` after healthy checks. All three default to `false`.
- **Never destructive automatically**: `RecoverMailboxDatabases` is never called by scheduled or UI/API/MCP maintenance runs. Damaged database files are reported as `corrupt-database` or `unreadable-database` findings so operators run `hermex-admin check-mailbox <email> --recover` explicitly.

## Multi-Pod Execution

- **Scheduled runs**: Each `hermex-admin` pod runs its own worker loop (`LockSQLiteMaintenance` scoped per node ID), scans local-node mailboxes (`MaildirsByHomeserver`), writes one summary row per pod to `sqlite_maintenance_runs`, and prunes run rows older than `retention_days`.
- **Manual runs**: Triggering a run from the Admin Panel, REST API, CLI, or MCP with no `target_email` fans out across all enabled cluster pods over signed Pod-Bridge RPC (`AdminOps` op `sqlite_maintenance`). Specifying `target_email` routes only to that mailbox's hosting pod.

## Management (UI, REST, CLI, MCP)

- **Admin Panel**: Open **Mailbox failures** (`/admin/ui/mailbox-failures`). The **SQLite maintenance** card remains available even when central logging is disabled. Read-only system administrators can view settings and run history; full system administrators can edit settings, trigger checks, and delete run rows.
- **REST API**:
  - `GET /admin/sqlite-maintenance/settings`, `PUT /admin/sqlite-maintenance/settings`
  - `POST /admin/sqlite-maintenance/run`
  - `GET /admin/sqlite-maintenance/runs`, `GET /admin/sqlite-maintenance/runs/{id}`, `DELETE /admin/sqlite-maintenance/runs/{id}`
- **CLI (`hermex-admin`)**:
  - `sqlite-maintenance-settings`
  - `set-sqlite-maintenance-settings [--enabled=on|off] [--interval-minutes=N] [--wal-mode=off|passive|truncate] [--auto-repair=on|off] [--auto-rebuild-fts=on|off] [--fts-optimize=on|off] [--check-content=on|off] [--retention-days=N]`
  - `run-sqlite-maintenance [--email=<addr>] [--wal-mode=off|passive|truncate] [--auto-repair=on|off] [--auto-rebuild-fts=on|off] [--fts-optimize=on|off] [--check-content=on|off]`
  - `list-sqlite-maintenance-runs [--node-id=<id>] [--status=ok|findings|error] [--limit=N]`
  - `show-sqlite-maintenance-run <id>`
  - `delete-sqlite-maintenance-run <id>`
- **MCP**: `show_sqlite_maintenance_settings`, `set_sqlite_maintenance_settings`, `run_sqlite_maintenance`, `list_sqlite_maintenance_runs`, `show_sqlite_maintenance_run`, `delete_sqlite_maintenance_run`.

## Validation Bounds

- `interval_minutes`: `15` to `10080` (default `360`).
- `wal_checkpoint_mode`: `off`, `passive`, or `truncate` (default `passive`).
- `retention_days`: `1` to `365` (default `30`).
- `enabled`: default `false`.
- `check_content_files`: default `true`.
