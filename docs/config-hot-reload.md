---
title: In-Process Hot-Reload (SIGHUP), Settings Epoch, and Read-Replica Routing
sidebar_label: Hot-Reload & Read Replica
---

# In-Process Hot-Reload (`SIGHUP`), Settings Epoch, and Read-Replica Routing

All 15 hermEX daemons support non-disruptive in-process configuration reloads via `SIGHUP`, cluster-wide synchronization through a monotonic MariaDB `settings_epoch` counter, and optional MariaDB read-replica routing for heavy reporting queries.

## Safe Reloadable `config.json` Fields

Sending `SIGHUP` (`systemctl reload hermex-<daemon>.service` or `kill -HUP <pid>`) reloads `config.json` and applies only safe fields:

- `log_level`: Minimum emitted severity (`debug`, `info`, `warn`, `error`; default `info`). Applied atomically to the running `logging.Logger`.
- `tls_cert` and `tls_key`: Fallback certificate pair in `tlscert.Provider` (both must be set or both empty). On parse or read failure, the previous certificate stays active.
- `read_replica_dsn`: Optional MariaDB DSN for read-only report/search pools. An empty value routes reads back to `database_dsn`; a failed open or ping leaves the previous pool active.

Changes to any other field (such as `database_dsn`, `log_database_dsn`, `relay_database_dsn`, bind addresses, secrets, `data_dir`, or `node_id`) are **not** applied in memory. The daemon preserves the running values, records the changed key names (never secret values) under `restart_required` in `/healthz`, and logs a `config.reload.restart_required` warning.

## MariaDB Read-Replica Routing

When `read_replica_dsn` is configured, read-only reporting queries in `SQLDirectory` and `logging.Reader` route to the replica pool:

- Audit log search (`ListAuditEvents`, `GetAuditEvent`)
- Message Trace search and detail (`ListMessageTraces`, `GetMessageTrace`)
- Storage analytics snapshots and mail volume (`ListStorageUsageSnapshots`, `ListStorageAttachmentStats`, `ListStorageUserActivity`, `ListDomainMailVolume`)
- eDiscovery case, custodian, search, export, and searchable-mailbox listings
- Login history listings (`ListLoginHistory`)
- Centralized log viewer queries (`system_logs` when `log_database_dsn` is unset)

Authentication, RBAC, locks, writes, forensic `VerifyAuditChain`, and `settings_epoch` polling always execute on the primary `database_dsn`. If a replica query fails, the reader transparently falls back to primary and increments the `fallbacks` counter reported in `read_replica` status (credentials are never exposed in status output).

## Multi-Pod Settings Epoch Synchronization

MariaDB table `settings_epoch` (migration `0199_settings_epoch.sql`) stores a monotonic single-row counter. Every daemon polls this row every 5 seconds. When the epoch advances:

- Connection limits (`connlimit`), HTTP rate limits (`httplimit`), and login lockout limits (`authlimit`) re-apply immediately.
- Stored TLS certificates and PQC settings refresh via `tlscert.Provider.Refresh`.
- Cluster HA routing settings refresh via `cluster.Router.RefreshHASettings`.
- Protocol-specific size and policy settings refresh where registered.

Every daemon reports its live `reload` summary (`epoch`, `log_level`, `read_replica_enabled`, `last_reload_at`, `last_reason`, `restart_required`, `last_error`) inside `/healthz`.

## Management Surfaces (UI, REST, CLI, MCP)

- **Admin UI**: **Live status** (`/admin/ui/status`) includes the **Hot-Reload & Settings Epoch** card with cluster epoch, per-daemon applied epoch, read-replica counters, **Reload config & bump epoch**, and **Bump epoch only** controls (CSRF-protected, full `SystemAdmin` only).
- **REST API** (`SystemAdminRO` for `GET`, full `SystemAdmin` for `POST`):
  - `GET /admin/config/epoch`
  - `POST /admin/config/epoch/bump`
  - `POST /admin/config/reload` (optional `{"node_id": N, "no_bump": bool, "reason": "..."}`)
  - `GET /admin/config/read-replica`
- **CLI** (`hermex-admin -config /etc/hermex/config.json`):
  - `show-config-epoch`
  - `bump-config-epoch [--reason=R]`
  - `reload-config [--node=N] [--local] [--no-bump] [--reason=R]`
  - `show-read-replica`
- **MCP**: `show_config_epoch`, `bump_config_epoch`, `reload_config`, `show_read_replica`.
- **Internal Pod Bridge**: `POST /_internal/cluster/pod/admin/reload` (HMAC + single-use nonce authenticated) reloads `config.json` on the target pod's `hermex-admin` daemon. To send `SIGHUP` to sibling daemons on bare-metal hosts for `config.json` file edits, run `systemctl reload 'hermex-*.service'` (each unit ships with `ExecReload=/bin/kill -HUP $MAINPID`).
